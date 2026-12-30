//! The MCP methods: tools and resources, each call answered by internal
//! REST requests with the caller's `Authorization` header.

use super::guard::{AuthProbe, Caller};
use super::internal::{Call, Internal, Reply};
use super::resources;
use super::tools::{self, Role, Switches};
use crate::engines::rel::MAX_STATEMENT_LEN;
use crate::server::timing::Arrival;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{header, request::Parts, HeaderValue, StatusCode};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ErrorData, Implementation, JsonObject,
    ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::ServerHandler;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

/// Key in the `_meta` of a tool result: microseconds from the arrival of the
/// HTTP request to the result.
const DURATION_KEY: &str = "org.luradb/duration-us";

#[derive(Clone)]
pub(crate) struct LuraMcp {
    pub(crate) internal: Internal,
    pub(crate) switches: Switches,
}

/// What a call carries over from its HTTP request.
struct Invocation {
    authorization: Option<HeaderValue>,
    peer: Option<SocketAddr>,
    arrival: Option<Arrival>,
    probe: Option<AuthProbe>,
}

impl Invocation {
    fn of(context: &RequestContext<RoleServer>) -> Self {
        let parts = context.extensions.get::<Parts>();
        Self {
            authorization: parts.and_then(|p| p.headers.get(header::AUTHORIZATION)).cloned(),
            peer: parts.and_then(|p| p.extensions.get::<ConnectInfo<SocketAddr>>()).map(|info| info.0),
            arrival: parts.and_then(|p| p.extensions.get::<Arrival>()).copied(),
            probe: parts.and_then(|p| p.extensions.get::<AuthProbe>()).cloned(),
        }
    }

    fn report(&self, accepted: bool) {
        if let Some(probe) = &self.probe {
            probe.report(accepted);
        }
    }

    /// `result` with the time the call took so far.
    fn timed(&self, result: CallToolResult) -> CallToolResult {
        match self.arrival {
            Some(arrival) => with_duration(result, arrival.0.elapsed()),
            None => result,
        }
    }
}

fn with_duration(result: CallToolResult, elapsed: Duration) -> CallToolResult {
    let meta = JsonObject::from_iter([(DURATION_KEY.to_string(), (elapsed.as_micros() as u64).into())]);
    result.with_meta(Some(meta.into()))
}

/// Stands in for the result once the credential was refused: the response
/// becomes HTTP 401 before it leaves.
fn refused() -> ErrorData {
    ErrorData::invalid_request("Unauthorized", None)
}

impl LuraMcp {
    /// Runs `calls` in order, stopping at a 401; `None` when the credential
    /// was refused.
    async fn run(&self, invocation: &Invocation, calls: &[Call]) -> Option<Vec<Reply>> {
        let mut replies = Vec::with_capacity(calls.len());
        for call in calls {
            let reply = self.internal.run(call, invocation.authorization.as_ref(), invocation.peer).await;
            if reply.status == StatusCode::UNAUTHORIZED {
                invocation.report(false);
                return None;
            }
            replies.push(reply);
        }
        invocation.report(true);
        Some(replies)
    }

    /// Checks the credential of a call that runs no request of its own.
    async fn authorized(&self, invocation: &Invocation) -> bool {
        self.run(invocation, &[Call::get("/store-api/auth/whoami".into())]).await.is_some()
    }
}

impl ServerHandler for LuraMcp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().enable_resources().build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new("luradb", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "LuraDB: each domain holds key-value, JSON document and relational (LuraSQL) data. Start \
                 with list_domains, then describe the domain, its tables or indexes. Every call runs with the \
                 permissions of the caller's API key. The data tools of an engine that is switched off \
                 answer 503.",
            )
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let role = context.extensions.get::<Parts>().and_then(|p| p.extensions.get::<Caller>()).map_or(Role::User, |c| c.0);
        std::future::ready(Ok(ListToolsResult::with_all_items(tools::listed(role, self.switches))))
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, ErrorData>> + Send + '_ {
        async move {
            let invocation = Invocation::of(&context);
            let spec = tools::find(&request.name).filter(|spec| spec.offered(self.switches));
            let planned = spec.map(|spec| {
                tools::plan(spec, &request.arguments.clone().unwrap_or_default(), MAX_STATEMENT_LEN)
            });
            let plan = match planned {
                Some(Ok(plan)) => plan,
                // Nothing runs: the credential still has to be valid.
                Some(Err(refusal)) => {
                    return if self.authorized(&invocation).await { Ok(invocation.timed(refusal.into_result()).into()) } else { Err(refused()) };
                }
                None => {
                    return if self.authorized(&invocation).await {
                        Err(ErrorData::invalid_params(format!("tool '{}' is not available", request.name), None))
                    } else {
                        Err(refused())
                    };
                }
            };
            let replies = self.run(&invocation, &plan.calls).await.ok_or_else(refused)?;
            Ok(invocation.timed(plan.result(&replies)).into())
        }
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, ErrorData>> + Send + '_ {
        std::future::ready(Ok(ListResourcesResult::with_all_items(resources::listed())))
    }

    fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourceTemplatesResult, ErrorData>> + Send + '_ {
        std::future::ready(Ok(ListResourceTemplatesResult::with_all_items(resources::templates())))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ReadResourceResponse, ErrorData>> + Send + '_ {
        async move {
            let invocation = Invocation::of(&context);
            let read = match resources::read(&request.uri) {
                Ok(read) => read,
                Err(e) => return if self.authorized(&invocation).await { Err(e) } else { Err(refused()) },
            };
            let replies = self.run(&invocation, &read.calls()).await.ok_or_else(refused)?;
            read.result(&request.uri, &replies).map(Into::into)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mcp_duration_is_in_whole_microseconds() {
        let meta = |elapsed: Duration| {
            let result = with_duration(CallToolResult::structured(json!({ "value": "clé" })), elapsed);
            serde_json::to_value(result).unwrap()["_meta"].clone()
        };
        assert_eq!(meta(Duration::from_micros(1500)), json!({ "org.luradb/duration-us": 1500 }));
        assert_eq!(meta(Duration::ZERO), json!({ "org.luradb/duration-us": 0 }));
        assert_eq!(meta(Duration::from_secs(2)), json!({ "org.luradb/duration-us": 2_000_000 }));
    }
}

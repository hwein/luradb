//! CSV/TSV file import: CREATE TABLE + bulk INSERT with inferred column
//! types -- the rel counterpart of the JSON bulk load. Two passes over the
//! fully-buffered file (no sampling, no streaming): Pass 1 infers one
//! LuraDB type per column; Pass 2 reserves the table in the catalog, builds the rows through
//! the existing per-row DML staging (`dml.rs`'s `stage_insert_row`) and writes table and rows
//! in one atomic batch -- no SQL text is ever built from file data.

use super::catalog::{ColumnInput, LinkTargets, TableInput, MAX_IDENTIFIER_LEN};
use super::cross_engine::LinkAuth;
use super::dml::{coerce_json, InsertChecks, RowPlan};
use super::error::RelStoreError;
use super::lexer::is_keyword;
use super::types::{ColumnType, ScalarValue};
use super::RelEngine;
use crate::core::coop::{self, YieldEvery};
use crate::engines::lsm::engine::BatchOp;
use crate::metrics::EngineKind;
use bytes::Bytes;
use csv::{ReaderBuilder, StringRecord};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Rows staged between two cooperative yields.
const IMPORT_ROW_YIELD_INTERVAL: u32 = 64;

/// Server-side file formats (no Excel/ODS/Sheets here).
#[derive(Debug, Clone, Copy)]
pub enum FileFormat {
    Csv,
    Tsv,
}

impl FileFormat {
    fn delimiter(self) -> u8 {
        match self {
            FileFormat::Csv => b',',
            FileFormat::Tsv => b'\t',
        }
    }
}

/// One column of the created table (response summary).
#[derive(Debug)]
pub struct ImportColumn {
    pub name: String,
    pub col_type: ColumnType,
    pub primary_key: bool,
    /// The original CSV header text (`header=true` only); `None` for the
    /// synthetic `_row` column and for `header=false`'s generated names.
    pub source_header: Option<String>,
}

/// One row-level import failure.
#[derive(Debug)]
pub struct ImportRowError {
    pub row: u64,
    pub error: String,
}

/// Result of [`RelEngine::create_table_from_file`].
#[derive(Debug)]
pub struct CreateFromFileResult {
    pub table: String,
    pub columns: Vec<ImportColumn>,
    pub imported: u64,
    pub failed: u64,
    pub errors: Vec<ImportRowError>,
}

/// Where a planned column's Pass-2 value comes from.
enum ColumnSource {
    /// The synthetic `_row` primary key: the 1-based data-row number.
    RowNumber,
    /// A CSV field, by its index in the parsed record.
    Csv(usize),
}

struct PlannedColumn {
    source: ColumnSource,
    input: ColumnInput,
    header: Option<String>,
}

impl RelEngine {
    /// Creates a table from an uploaded CSV/TSV file with its rows, in one
    /// atomic write: an error or a dropped request never leaves the table
    /// without its rows or rows without their table.
    /// `pk` is the caller's raw query value, if any; matched against the
    /// normalized column names case-insensitively, with the same keyword
    /// suffix a column header gets.
    /// Parsing, header normalization and Pass-1 inference are pure CPU work
    /// and run on the blocking pool, which is why the body
    /// arrives owned; the row pass below stays on the engine thread.
    pub async fn create_table_from_file(
        &self,
        domain: &str,
        table: &str,
        format: FileFormat,
        header: bool,
        pk: Option<&str>,
        body: Bytes,
    ) -> Result<CreateFromFileResult, RelStoreError> {
        if is_keyword(table) {
            return Err(RelStoreError::InvalidIdentifier(format!(
                "'{table}' is a reserved word in LuraSQL and cannot be used as a table name"
            )));
        }
        let max_columns = self.catalog.max_columns();
        let pk = pk.map(|s| avoid_keyword(s.to_ascii_lowercase()));
        let owned_pk = pk.clone();
        let ParsedFile { raw_headers, data_records, names, col_types } =
            coop::offload(move || parse_file(format, header, &body, owned_pk.as_deref(), max_columns))
                .await?;
        let column_count = raw_headers.len();

        // Column plan, in the table's final column order: a
        // synthetic `_row` PK when none was requested, else the CSV columns
        // in their natural order with the requested one marked as PK.
        let mut planned: Vec<PlannedColumn> = Vec::with_capacity(column_count + 1);
        if pk.is_none() {
            let mut row_col = ColumnInput::new("_row", ColumnType::Integer);
            row_col.primary_key = true;
            planned.push(PlannedColumn { source: ColumnSource::RowNumber, input: row_col, header: None });
        }
        for (i, name) in names.iter().enumerate() {
            let mut input = ColumnInput::new(name, col_types[i]);
            input.primary_key = pk.as_deref() == Some(name.as_str());
            planned.push(PlannedColumn { source: ColumnSource::Csv(i), input, header: raw_headers[i].clone() });
        }

        // Pass 2, part 1: validates the table and reserves its id -- nothing
        // else is persisted, and the table is not visible yet.
        let table_input =
            TableInput { name: table.to_string(), columns: planned.iter().map(|p| p.input.clone()).collect() };
        // Dropped on every way out, after the commit on success.
        let (dom, schema, _reservation) =
            self.catalog.create_table_reserve(&self.domains, domain, table_input).await?;
        let prefix = &dom.system_prefix;

        let columns: Vec<ImportColumn> = planned
            .iter()
            .zip(&schema.columns)
            .map(|(p, c)| ImportColumn {
                name: c.name.clone(),
                col_type: c.col_type,
                primary_key: c.primary_key,
                source_header: p.header.clone(),
            })
            .collect();

        // Pass 2, part 2: builds every row through the same per-row staging
        // (NOT NULL/PK-dup/size/UNIQUE/REFERENCES checks, index entries) the
        // SQL/REST write paths use -- a row that fails is logged and skipped.
        let mut imported = 0u64;
        let mut errors: Vec<ImportRowError> = Vec::new();
        let mut seen_pk: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_unique: HashSet<(u32, Vec<u8>)> = HashSet::new();
        let mut ops: Vec<BatchOp> = Vec::new();

        let write_start = std::time::Instant::now();
        let snapshot = self.engine.snapshot().await;
        let mut coop = YieldEvery::new(IMPORT_ROW_YIELD_INTERVAL);
        for (row_number, record_result) in (1u64..).zip(&data_records) {
            coop.tick().await;
            let record = match record_result {
                Ok(r) => r,
                Err(e) => {
                    errors.push(ImportRowError { row: row_number, error: e.to_string() });
                    continue;
                }
            };

            let mut values: HashMap<u16, ScalarValue> = HashMap::with_capacity(schema.columns.len());
            let mut cell_error: Option<String> = None;
            for (p, col) in planned.iter().zip(&schema.columns) {
                let scalar = match p.source {
                    ColumnSource::RowNumber => ScalarValue::Integer(row_number as i64),
                    ColumnSource::Csv(i) => match record.get(i).filter(|v| !v.is_empty()) {
                        None => ScalarValue::Null,
                        Some(raw) => match coerce_cell(col.col_type, raw) {
                            Ok(v) => v,
                            Err(msg) => {
                                cell_error = Some(msg);
                                break;
                            }
                        },
                    },
                };
                values.insert(col.col_id, scalar);
            }
            if let Some(msg) = cell_error {
                errors.push(ImportRowError { row: row_number, error: msg });
                continue;
            }

            let plan = RowPlan::new(values);
            match self
                .stage_insert_row(
                    domain,
                    &schema,
                    &LinkTargets::default(), // no REFERENCES column is ever inferred
                    prefix,
                    &plan,
                    snapshot.snapshot(),
                    &mut seen_pk,
                    &mut seen_unique,
                    &mut ops,
                    LinkAuth::full(), // no KVREF/JSONREF column is ever inferred
                    InsertChecks::All,
                )
                .await
            {
                Ok(_) => imported += 1,
                Err(e) => errors.push(ImportRowError { row: row_number, error: e.to_string() }),
            }
        }
        #[cfg(test)]
        {
            let hook = self.import_parked.lock().take();
            if let Some(hook) = hook {
                hook.pause().await;
            }
        }

        // Pass 2, part 3: table and rows in one batch.
        {
            let _wg = self.write_guard.lock().await;
            self.catalog.create_table_commit(&self.domains, domain, &schema, ops).await?;
        }
        for _ in 0..imported {
            self.metrics.record_rel_dml_statement("insert");
        }
        self.metrics.record_engine_write(EngineKind::Rel, write_start.elapsed().as_micros() as u64);

        let failed = errors.len() as u64;
        Ok(CreateFromFileResult { table: schema.name, columns, imported, failed, errors })
    }
}

type DataRecords = Vec<Result<StringRecord, csv::Error>>;

/// Everything [`RelEngine::create_table_from_file`] derives from the file
/// alone — the result of the offloaded parse pass.
struct ParsedFile {
    raw_headers: Vec<Option<String>>,
    data_records: DataRecords,
    /// Normalized column names, one per file column.
    names: Vec<String>,
    /// Pass-1 inferred type, one per file column.
    col_types: Vec<ColumnType>,
}

/// The whole file-derived half of the import: read, column
/// cap, header normalization, `_row`/PK checks and Pass-1 inference. Pure —
/// it touches no engine state, so it runs on the blocking pool.
fn parse_file(
    format: FileFormat,
    header: bool,
    body: &[u8],
    pk: Option<&str>,
    max_columns: usize,
) -> Result<ParsedFile, RelStoreError> {
    let (raw_headers, data_records) = read_records(format, header, body)?;
    let column_count = raw_headers.len();
    // Cap first: normalization and inference below are per-column work, so
    // a header far past the limit must be rejected before paying for it —
    // `create_table` would reject the schema anyway.
    if column_count > max_columns {
        return Err(RelStoreError::LimitExceeded {
            which: "max_columns".to_string(),
            max: max_columns,
        });
    }
    let names = normalize_headers(&raw_headers);

    // `_row` reservation: only allowed as a file column when it
    // is itself the chosen PK.
    if let Some(pos) = names.iter().position(|n| n == "_row") {
        if pk != Some("_row") {
            return Err(RelStoreError::InvalidSchema(format!(
                "column '{}' normalizes to the reserved name '_row' \
                 (use ?pk=_row to make it the primary key)",
                raw_headers[pos].as_deref().unwrap_or("_row")
            )));
        }
    }
    if let Some(pk_name) = pk {
        if !names.iter().any(|n| n == pk_name) {
            return Err(RelStoreError::InvalidSchema(format!("pk column '{pk_name}' not found")));
        }
    }

    // Pass 1: narrowest type per column over every non-empty
    // value of the fully-buffered file.
    let col_types: Vec<ColumnType> = (0..column_count)
        .map(|i| {
            let values = data_records
                .iter()
                .filter_map(|r| r.as_ref().ok())
                .filter_map(move |r| r.get(i))
                .filter(|v| !v.is_empty());
            infer_column_type(values)
        })
        .collect();

    Ok(ParsedFile { raw_headers, data_records, names, col_types })
}

/// Reads the file into `(raw_headers, data_records)`: with
/// `header=true` the first record supplies `Some(text)` per column; with
/// `header=false` every entry is `None` (the caller assigns `col_N`). Row
/// numbering is 1-based over `data_records`, uniform for both modes.
/// UTF-8 validation comes from the crate's `StringRecord` -- an
/// invalid header record surfaces here; an invalid *data* record is left as
/// its `Err` for the per-row loop to report and skip.
fn read_records(
    format: FileFormat,
    header: bool,
    body: &[u8],
) -> Result<(Vec<Option<String>>, DataRecords), RelStoreError> {
    let reader =
        ReaderBuilder::new().delimiter(format.delimiter()).has_headers(false).flexible(false).from_reader(body);
    let mut records = reader.into_records();

    let first = records
        .next()
        .transpose()
        .map_err(|e| RelStoreError::InvalidSchema(format!("cannot read the file's column header: {e}")))?;
    let Some(first) = first else {
        return Err(RelStoreError::InvalidSchema("file is empty".to_string()));
    };
    if first.is_empty() {
        return Err(RelStoreError::InvalidSchema("file has no columns".to_string()));
    }

    if header {
        let raw_headers = (0..first.len()).map(|i| Some(first.get(i).unwrap_or("").to_string())).collect();
        Ok((raw_headers, records.collect()))
    } else {
        let raw_headers = vec![None; first.len()];
        let mut data_records = vec![Ok(first)];
        data_records.extend(records);
        Ok((raw_headers, data_records))
    }
}

/// Header normalization: trim, lowercase, invalid chars -> `_`,
/// leading digit -> prefix `c`, empty -> `col_{i}`, over `MAX_IDENTIFIER_LEN`
/// -> truncated, a LuraSQL keyword -> `_` appended, collisions (including ones truncation creates) -> `_2`,
/// `_3`, … suffixed, still within the length cap.
fn normalize_headers(raw: &[Option<String>]) -> Vec<String> {
    let mut names: Vec<String> = raw
        .iter()
        .enumerate()
        .map(|(i, h)| match h {
            Some(text) => normalize_one_header(text, i + 1),
            None => format!("col_{}", i + 1),
        })
        .collect();
    dedupe_names(&mut names);
    names
}

fn normalize_one_header(raw: &str, position: usize) -> String {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return format!("col_{position}");
    }
    let sanitized: String = trimmed
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' { c } else { '_' })
        .collect();
    let prefixed = if sanitized.starts_with(|c: char| c.is_ascii_digit()) {
        format!("c{sanitized}")
    } else {
        sanitized
    };
    if prefixed.len() > MAX_IDENTIFIER_LEN {
        prefixed.chars().take(MAX_IDENTIFIER_LEN).collect()
    } else {
        avoid_keyword(prefixed)
    }
}

/// Appends `_` to a LuraSQL keyword so SQL can name the column.
fn avoid_keyword(mut name: String) -> String {
    if is_keyword(&name) {
        name.push('_');
    }
    name
}

/// Suffixes `_2`, `_3`, … onto later occurrences of a name already seen —
/// left to right, so the first column keeps the bare name.
fn dedupe_names(names: &mut [String]) {
    let mut seen: HashSet<String> = HashSet::with_capacity(names.len());
    // Where the probe for a repeated name resumes. Without it a run of equal
    // headers restarts at `_2` every time, i.e. quadratic work; `seen` still
    // decides uniqueness, so a stale hint only costs a few extra probes.
    let mut resume: HashMap<String, u32> = HashMap::new();
    for name in names.iter_mut() {
        if seen.insert(name.clone()) {
            continue;
        }
        let original = name.clone();
        let mut n = resume.get(&original).copied().unwrap_or(2);
        loop {
            let suffix = format!("_{n}");
            let max_base = MAX_IDENTIFIER_LEN.saturating_sub(suffix.len());
            let base: String = name.chars().take(max_base).collect();
            let candidate = format!("{base}{suffix}");
            n += 1;
            if seen.insert(candidate.clone()) {
                resume.insert(original, n);
                *name = candidate;
                break;
            }
        }
    }
}

/// Pass-1 type inference: the narrowest type that parses every
/// given (already non-empty) value, in the fixed order INTEGER -> REAL ->
/// BOOLEAN -> TIMESTAMP -> TEXT; TEXT always matches, so this never fails.
/// A column with no values at all (empty iterator: either truly all-empty,
/// or every value already excluded by the caller) is TEXT.
fn infer_column_type<'a>(values: impl Iterator<Item = &'a str> + Clone) -> ColumnType {
    const CANDIDATES: [ColumnType; 4] =
        [ColumnType::Integer, ColumnType::Real, ColumnType::Boolean, ColumnType::Timestamp];
    for ct in CANDIDATES {
        let mut saw_value = false;
        let mut all_match = true;
        for v in values.clone() {
            saw_value = true;
            if coerce_cell(ct, v).is_err() {
                all_match = false;
                break;
            }
        }
        if saw_value && all_match {
            return ct;
        }
    }
    ColumnType::Text
}

/// Coerces one raw (non-empty) CSV field into `col_type`'s `ScalarValue`,
/// reusing the exact `coerce_json` rules DML value binding uses everywhere
/// else -- in particular its TIMESTAMP parser (millis or
/// ISO-8601) and its rejection of non-finite REAL values (`serde_json`'s
/// `Number` cannot hold NaN/±Inf). A value Pass 1 accepted as REAL but that
/// doesn't actually fit (e.g. "inf") surfaces here as a normal per-row
/// failure instead of silently becoming NULL.
fn coerce_cell(col_type: ColumnType, raw: &str) -> Result<ScalarValue, String> {
    let json_value = match col_type {
        ColumnType::Integer => raw.parse::<i64>().ok().map(Value::from),
        ColumnType::Real => raw.parse::<f64>().ok().filter(|f| f.is_finite()).map(Value::from),
        ColumnType::Boolean => match raw.to_ascii_lowercase().as_str() {
            "true" => Some(Value::Bool(true)),
            "false" => Some(Value::Bool(false)),
            _ => None,
        },
        ColumnType::Timestamp | ColumnType::Text => Some(Value::String(raw.to_string())),
        ColumnType::KvRef | ColumnType::JsonRef => None, // never inferred for a CSV column
    };
    let json_value = json_value.ok_or_else(|| format!("'{raw}' does not fit column type {col_type:?}"))?;
    coerce_json(col_type, &json_value, "csv cell").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelStoreConfig;
    use crate::engines::lsm::engine::TestHook;
    use crate::engines::rel::{keys, ExecOutcome, RelDomainPurger, RelDomainState};
    use crate::metrics::{MetricsConfig, MetricsStore};
    use std::sync::Arc;

    /// A CSV body with `rows` data rows over `id,label`.
    fn wide_csv(rows: usize) -> Bytes {
        let mut csv = String::from("id,label\n");
        for i in 0..rows {
            csv.push_str(&format!("{i},row{i}\n"));
        }
        Bytes::from(csv)
    }

    // Unindexed SELECT vs PK point: the scanning
    // statement hands the thread back, so the point read spawned after it
    // answers first.
    #[test]
    fn test_unindexed_select_interleaves_with_pk_point_select() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_engine_with(RelStoreConfig::default()).await;
            rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, wide_csv(20_000))
                .await
                .unwrap();

            let scanner = Arc::clone(&rel);
            let reader = Arc::clone(&rel);
            let order = crate::core::coop::completion_order(
                async move {
                    // Unindexed residual matching nothing: every one of the
                    // 20 000 candidate rows is fetched and filtered out.
                    let out = scanner.execute("default", "SELECT * FROM t WHERE label = 'none'", &[]).await;
                    match out.unwrap() {
                        ExecOutcome::Select(r) => assert!(r.rows.is_empty()),
                        o => panic!("expected SELECT, got {o:?}"),
                    }
                },
                async move {
                    let out = reader.execute("default", "SELECT * FROM t WHERE _row = 5", &[]).await;
                    match out.unwrap() {
                        ExecOutcome::Select(r) => assert_eq!(r.rows.len(), 1),
                        o => panic!("expected SELECT, got {o:?}"),
                    }
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    // Import vs SELECT on another table of the same domain: the import
    // hands the thread back between its rows.
    #[test]
    fn test_import_interleaves_with_select_on_another_table() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_engine_with(RelStoreConfig::default()).await;
            rel.execute("default", "CREATE TABLE other (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            rel.execute("default", "INSERT INTO other VALUES (1)", &[]).await.unwrap();

            let importer = Arc::clone(&rel);
            let reader = Arc::clone(&rel);
            let order = crate::core::coop::completion_order(
                async move {
                    let result = importer
                        .create_table_from_file("default", "t", FileFormat::Csv, true, None, wide_csv(10_000))
                        .await
                        .unwrap();
                    assert_eq!(result.imported, 10_000);
                    assert_eq!(result.failed, 0);
                },
                async move {
                    let out = reader.execute("default", "SELECT * FROM other WHERE id = 1", &[]).await;
                    match out.unwrap() {
                        ExecOutcome::Select(r) => assert_eq!(r.rows.len(), 1),
                        o => panic!("expected SELECT, got {o:?}"),
                    }
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    // Unindexed UPDATE vs PK point SELECT: the
    // candidate scan hands the thread back. The UPDATE matches nothing, so
    // it never reaches a commit that would suspend on its own.
    #[test]
    fn test_unindexed_update_interleaves_with_pk_point_select() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _d) = make_engine_with(RelStoreConfig::default()).await;
            rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, wide_csv(20_000))
                .await
                .unwrap();

            let updater = Arc::clone(&rel);
            let reader = Arc::clone(&rel);
            let order = crate::core::coop::completion_order(
                async move {
                    let out = updater
                        .execute("default", "UPDATE t SET label = 'x' WHERE label = 'none'", &[])
                        .await;
                    match out.unwrap() {
                        ExecOutcome::Dml(r) => assert_eq!(r.affected, 0),
                        o => panic!("expected DML, got {o:?}"),
                    }
                },
                async move {
                    let out = reader.execute("default", "SELECT * FROM t WHERE _row = 5", &[]).await;
                    match out.unwrap() {
                        ExecOutcome::Select(r) => assert_eq!(r.rows.len(), 1),
                        o => panic!("expected SELECT, got {o:?}"),
                    }
                },
            )
            .await;
            assert_eq!(order, ["small", "long"]);
        })
    }

    async fn make_engine_with(overrides: RelStoreConfig) -> (Arc<RelEngine>, tempfile::TempDir) {
        let dir = tempfile::TempDir::new().unwrap();
        let config = RelStoreConfig {
            wal_path: dir.path().join("rel.wal").to_string_lossy().into_owned(),
            vlog_path: dir.path().join("rel.vlog").to_string_lossy().into_owned(),
            sstable_dir: dir.path().join("rel_sstables").to_string_lossy().into_owned(),
            ..overrides
        };
        let metrics = MetricsStore::new(MetricsConfig::default());
        let cross_engine = crate::engines::rel::CrossEngineResolver::disabled(Arc::clone(&metrics));
        let engine = RelEngine::bootstrap(&config, metrics, cross_engine).await.unwrap();
        (engine, dir)
    }

    async fn make_engine() -> (Arc<RelEngine>, tempfile::TempDir) {
        make_engine_with(RelStoreConfig::default()).await
    }

    async fn select_all(rel: &RelEngine, sql: &str) -> (Vec<(String, ColumnType)>, Vec<Vec<ScalarValue>>) {
        match rel.execute("default", sql, &[]).await.unwrap() {
            ExecOutcome::Select(r) => (r.columns, r.rows),
            other => panic!("expected SELECT, got {other:?}"),
        }
    }

    // 1. CSV with header, mixed types -> success; schema as inferred; `_row`
    //    PK; every row readable via SELECT.
    #[test]
    fn test_csv_header_mixed_types_and_row_pk() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let csv = "id,amount,active,Date,label\n\
                   1,42,true,2024-01-01T00:00:00Z,alpha\n\
                   2,7.5,false,2024-02-01T00:00:00Z,beta\n";
            let result = rel
                .create_table_from_file("default", "sales", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes()))
                .await
                .unwrap();
            assert_eq!(result.table, "sales");
            assert_eq!(result.imported, 2);
            assert_eq!(result.failed, 0);
            assert!(result.errors.is_empty());

            let by_name = |n: &str| result.columns.iter().find(|c| c.name == n).unwrap();
            let row_col = by_name("_row");
            assert_eq!(row_col.col_type, ColumnType::Integer);
            assert!(row_col.primary_key);
            assert!(row_col.source_header.is_none());
            assert_eq!(by_name("amount").col_type, ColumnType::Real, "1 int + 1 real value -> REAL");
            assert_eq!(by_name("date").col_type, ColumnType::Timestamp);
            assert_eq!(by_name("date").source_header.as_deref(), Some("Date"));
            assert_eq!(by_name("label").col_type, ColumnType::Text);

            let (cols, rows) = select_all(&rel, "SELECT _row, id, amount, active, label FROM sales ORDER BY _row").await;
            assert_eq!(cols[0].1, ColumnType::Integer);
            assert_eq!(rows.len(), 2);
            assert_eq!(
                rows[0],
                vec![
                    ScalarValue::Integer(1),
                    ScalarValue::Integer(1),
                    ScalarValue::Real(42.0),
                    ScalarValue::Boolean(true),
                    ScalarValue::Text("alpha".to_string()),
                ]
            );
        })
    }

    // 2. TSV variant -> identical result, delimiter aside.
    #[test]
    fn test_tsv_variant_identical_result() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let tsv = "id\tamount\n1\t10\n2\t20\n";
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Tsv, true, None, Bytes::copy_from_slice(tsv.as_bytes())).await.unwrap();
            assert_eq!(result.imported, 2);
            assert_eq!(result.columns.iter().find(|c| c.name == "amount").unwrap().col_type, ColumnType::Integer);
            let (_, rows) = select_all(&rel, "SELECT id, amount FROM t ORDER BY id").await;
            assert_eq!(rows[1], vec![ScalarValue::Integer(2), ScalarValue::Integer(20)]);
        })
    }

    // 3. header=false -> generated names col_1..col_n, no source_header
    //    anywhere.
    #[test]
    fn test_header_false_generates_col_names() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let csv = "1,alpha\n2,beta\n";
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Csv, false, None, Bytes::copy_from_slice(csv.as_bytes())).await.unwrap();
            let names: Vec<&str> = result.columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, vec!["_row", "col_1", "col_2"]);
            assert!(result.columns.iter().all(|c| c.source_header.is_none()));
        })
    }

    // 4. Header normalization: punctuation -> `_`, source_header preserved,
    //    a collision suffixed, an overlong header truncated to the
    //    identifier cap.
    #[test]
    fn test_header_normalization_and_collisions() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let long = "a".repeat(60);
            let csv = format!("Revenue (EUR),revenue (eur),{long}\n1,2,3\n");
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes())).await.unwrap();
            // columns[0] is the synthetic _row; the three CSV columns follow in order.
            assert_eq!(result.columns[1].name, "revenue__eur_");
            assert_eq!(result.columns[1].source_header.as_deref(), Some("Revenue (EUR)"));
            assert_eq!(result.columns[2].name, "revenue__eur__2", "collision with column 1 after normalization");
            assert_eq!(result.columns[3].name.len(), MAX_IDENTIFIER_LEN, "truncated to the identifier cap");
        })
    }

    // 5. Type inference cascade: "1,2,x" -> TEXT; "1,2.5" -> REAL; an empty
    //    field is nullable and reads back as NULL.
    #[test]
    fn test_type_inference_cascade_and_nullable() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let csv = "mixed,real_col,gap\n1,1,x\n2,2.5,\nx,,\n";
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes())).await.unwrap();
            let ty = |name: &str| result.columns.iter().find(|c| c.name == name).unwrap().col_type;
            assert_eq!(ty("mixed"), ColumnType::Text, "a non-numeric value forces TEXT");
            assert_eq!(ty("real_col"), ColumnType::Real, "an int and a real value together -> REAL");
            assert_eq!(ty("gap"), ColumnType::Text, "its only non-empty value is text");

            let (_, rows) = select_all(&rel, "SELECT gap FROM t WHERE _row = 2").await;
            assert_eq!(rows[0][0], ScalarValue::Null, "an empty field reads back as NULL");
        })
    }

    // 6. `?pk=id` with a unique column -> adopted as PK, no `_row`; a
    //    duplicate value fails just that row, the rest still import.
    #[test]
    fn test_pk_query_param_unique_and_duplicate() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let csv = "id,name\n1,alpha\n2,beta\n2,gamma\n";
            let result = rel
                .create_table_from_file("default", "t", FileFormat::Csv, true, Some("id"), Bytes::copy_from_slice(csv.as_bytes()))
                .await
                .unwrap();
            assert!(!result.columns.iter().any(|c| c.name == "_row"), "no synthetic _row when ?pk= is set");
            assert!(result.columns.iter().find(|c| c.name == "id").unwrap().primary_key);
            assert_eq!(result.imported, 2);
            assert_eq!(result.failed, 1);
            assert_eq!(result.errors[0].row, 3, "the third data row (duplicate id=2) fails");

            let (_, rows) = select_all(&rel, "SELECT id FROM t ORDER BY id").await;
            assert_eq!(rows, vec![vec![ScalarValue::Integer(1)], vec![ScalarValue::Integer(2)]]);
        })
    }

    // 7. Row errors: a mismatched column count and an overlong TEXT cell
    //    each fail just that row (numbered), the import continues past them.
    #[test]
    fn test_row_errors_continue_import() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let too_long = "x".repeat(64 * 1024 + 1);
            let csv = format!("id,label\n1,ok\n2,a,extra\n3,{too_long}\n4,fine\n");
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes())).await.unwrap();
            assert_eq!(result.imported, 2, "rows 1 and 4 succeed");
            assert_eq!(result.failed, 2);
            let rows: Vec<u64> = result.errors.iter().map(|e| e.row).collect();
            assert_eq!(rows, vec![2, 3]);
            assert!(result.errors[0].error.to_lowercase().contains("field") || result.errors[0].error.contains('3'));

            let (_, sel) = select_all(&rel, "SELECT id FROM t ORDER BY id").await;
            assert_eq!(sel, vec![vec![ScalarValue::Integer(1)], vec![ScalarValue::Integer(4)]]);
        })
    }

    // A row rejected for its size does not make a later valid row with the
    // same primary key a duplicate.
    #[test]
    fn import_failed_row_does_not_block_its_primary_key() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine_with(RelStoreConfig { max_row_size: 4096, ..Default::default() }).await;
            let csv = format!("id,label\n1,{}\n1,short\n2,b\n", "x".repeat(5000));
            let result = rel
                .create_table_from_file("default", "t", FileFormat::Csv, true, Some("id"), Bytes::from(csv))
                .await
                .unwrap();
            assert_eq!((result.imported, result.failed), (2, 1), "{:?}", result.errors);
            assert_eq!(result.errors[0].row, 1);
            assert!(result.errors[0].error.contains("4096"), "{}", result.errors[0].error);

            let (_, rows) = select_all(&rel, "SELECT id, label FROM t ORDER BY id").await;
            let row = |id, label: &str| vec![ScalarValue::Integer(id), ScalarValue::Text(label.to_string())];
            assert_eq!(rows, vec![row(1, "short"), row(2, "b")]);
        })
    }

    // 7b. Invalid UTF-8 in a data row fails just that row; the import
    //     continues.
    #[test]
    fn test_invalid_utf8_row_fails_but_import_continues() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let mut body = b"id,label\n1,ok\n2,".to_vec();
            body.push(0xFF); // a lone byte that is not valid UTF-8 on its own
            body.extend_from_slice(b"\n3,fine\n");

            let result = rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::from(body)).await.unwrap();
            assert_eq!(result.imported, 2, "rows 1 and 3 succeed");
            assert_eq!(result.failed, 1);
            assert_eq!(result.errors[0].row, 2);
        })
    }

    // Valid multi-byte UTF-8 (as opposed to the invalid bytes above) is not a
    // row error: a TEXT value round-trips exactly (project convention: a
    // non-German multi-byte example, not literal invalid encoding).
    #[test]
    fn test_multibyte_utf8_value_roundtrips() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let csv = "id,label\n1,cl\u{e9}\n2,\u{1F600}\n";
            let result =
                rel.create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes())).await.unwrap();
            assert_eq!(result.imported, 2);
            assert_eq!(result.columns.iter().find(|c| c.name == "label").unwrap().col_type, ColumnType::Text);

            let (_, rows) = select_all(&rel, "SELECT label FROM t ORDER BY _row").await;
            assert_eq!(rows[0][0], ScalarValue::Text("cl\u{e9}".to_string()));
            assert_eq!(rows[1][0], ScalarValue::Text("\u{1F600}".to_string()));
        })
    }

    // The column cap is checked before any per-column work, so a header far
    // past it costs nothing: 5000 identical headers (which would otherwise be
    // normalized and deduplicated first) are rejected against the 128-column
    // cap, and no name normalization result can be observed.
    #[test]
    fn test_oversized_header_rejected_before_normalization() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let header = vec!["a"; 5_000].join(",");
            let row = vec!["1"; 5_000].join(",");
            let csv = format!("{header}\n{row}\n");

            let err = rel
                .create_table_from_file("default", "wide", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes()))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { ref which, .. } if which == "max_columns"), "got: {err}");
            assert!(rel.get_object("default", "wide").is_err(), "no table created");
        })
    }

    // Repeated headers keep their left-to-right suffixes even though the probe
    // now resumes at the last suffix used instead of restarting at `_2`.
    #[test]
    fn test_dedupe_names_suffixes_stay_sequential() {
        let mut names: Vec<String> = vec!["col".to_string(); 5];
        dedupe_names(&mut names);
        assert_eq!(names, vec!["col", "col_2", "col_3", "col_4", "col_5"]);

        // A name that already looks like another's suffix must not be stolen:
        // `col_2` is taken by the literal header, so the duplicate skips it.
        let mut mixed: Vec<String> =
            ["col", "col_2", "col"].iter().map(|s| s.to_string()).collect();
        dedupe_names(&mut mixed);
        assert_eq!(mixed, vec!["col", "col_2", "col_3"]);
    }

    #[test]
    fn test_keyword_headers_get_underscore_suffix() {
        let raw = |h: &str| h.split(',').map(|s| Some(s.to_string())).collect::<Vec<_>>();
        assert_eq!(
            normalize_headers(&raw("id,group,key,order,limit,count,text,timestamp,default")),
            ["id", "group", "key_", "order_", "limit_", "count_", "text_", "timestamp_", "default_"]
        );
        assert_eq!(normalize_headers(&raw("Key,ORDER")), ["key_", "order_"]);
        assert_eq!(normalize_headers(&raw("key,key_")), ["key_", "key__2"]);
    }

    #[test]
    fn test_documented_header_example() {
        let raw = |h: &str| h.split(',').map(|s| Some(s.to_string())).collect::<Vec<_>>();
        assert_eq!(
            normalize_headers(&raw("SKU,Product Name,2024 Price,,sku,Order")),
            ["sku", "product_name", "c2024_price", "col_4", "sku_2", "order_"]
        );
    }

    #[test]
    fn test_keyword_pk_matches_suffixed_column() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let result = rel
                .create_table_from_file("default", "t", FileFormat::Csv, true, Some("KEY"), Bytes::from_static(b"id,key,order\n1,a,x\n"))
                .await
                .unwrap();
            let names: Vec<&str> = result.columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(names, ["id", "key_", "order_"]);
            let key = &result.columns[1];
            assert!(key.primary_key);
            assert_eq!(key.source_header.as_deref(), Some("key"));
            assert!(!result.columns[0].primary_key);
        })
    }

    #[test]
    fn test_keyword_table_name_rejected_before_any_work() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            // An invalid file would fail differently if it were read first.
            for name in ["select", "SELECT"] {
                let err = rel
                    .create_table_from_file("default", name, FileFormat::Csv, true, None, Bytes::from_static(b""))
                    .await
                    .unwrap_err();
                assert!(matches!(err, RelStoreError::InvalidIdentifier(_)), "got: {err}");
                assert!(
                    err.to_string().contains(&format!("'{name}' is a reserved word in LuraSQL and cannot be used as a table name")),
                    "got: {err}"
                );
                assert!(rel.get_object("default", "select").is_err(), "no table created");
            }
        })
    }

    // 8. Top-level failures: an existing table name, an
    //    empty file, too many columns, and an unknown `?pk=` column each
    //    fail before any table is created.
    #[test]
    fn test_top_level_failures_create_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.execute("default", "CREATE TABLE t (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            let err = rel
                .create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::from_static(b"a,b\n1,2\n"))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");

            let err = rel.create_table_from_file("default", "empty", FileFormat::Csv, true, None, Bytes::from_static(b"")).await.unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
            assert!(rel.get_object("default", "empty").is_err(), "no table created");

            let header: Vec<String> = (0..129).map(|i| format!("c{i}")).collect();
            let csv = format!("{}\n{}\n", header.join(","), vec!["1"; 129].join(","));
            let err = rel
                .create_table_from_file("default", "wide", FileFormat::Csv, true, None, Bytes::copy_from_slice(csv.as_bytes()))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { .. }), "got: {err}");
            assert!(rel.get_object("default", "wide").is_err(), "no table created");

            let err = rel
                .create_table_from_file("default", "u", FileFormat::Csv, true, Some("ghost"), Bytes::from_static(b"a,b\n1,2\n"))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
            assert!(rel.get_object("default", "u").is_err(), "no table created");
        })
    }

    // 10. A header column literally named `_row` without `?pk=_row` -> 400
    //     (InvalidSchema); with `?pk=_row` it is accepted and used as-is,
    //     not replaced by a generated row number.
    #[test]
    fn test_row_header_conflict_without_pk_row() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let err = rel
                .create_table_from_file("default", "t", FileFormat::Csv, true, None, Bytes::from_static(b"_row,name\n1,a\n"))
                .await
                .unwrap_err();
            assert!(matches!(err, RelStoreError::InvalidSchema(_)), "got: {err}");
            assert!(rel.get_object("default", "t").is_err());

            let result = rel
                .create_table_from_file("default", "t2", FileFormat::Csv, true, Some("_row"), Bytes::from_static(b"_row,name\n5,a\n"))
                .await
                .unwrap();
            assert_eq!(result.columns.len(), 2);
            assert!(result.columns.iter().find(|c| c.name == "_row").unwrap().primary_key);
            let (_, rows) = select_all(&rel, "SELECT _row FROM t2").await;
            assert_eq!(rows[0][0], ScalarValue::Integer(5), "uses the file's own value, not a generated row number");
        })
    }

    type Import = compio::runtime::JoinHandle<Result<CreateFromFileResult, RelStoreError>>;

    /// Imports `body` as table `t` of `domain`.
    async fn import(rel: &RelEngine, domain: &str, body: Bytes) -> Result<CreateFromFileResult, RelStoreError> {
        rel.create_table_from_file(domain, "t", FileFormat::Csv, true, Some("id"), body).await
    }

    /// Starts [`import`] and returns once it is parked before its write.
    async fn park_import(rel: &Arc<RelEngine>, domain: &'static str, body: Bytes) -> (Arc<TestHook>, Import) {
        let hook = rel.park_next_import();
        let rel = Arc::clone(rel);
        let mut import = compio::runtime::spawn(async move { import(&rel, domain, body).await });
        hook.reached_by(&mut import).await;
        (hook, import)
    }

    async fn count_rows(rel: &RelEngine) -> i64 {
        match select_all(rel, "SELECT COUNT(*) FROM t").await.1[0][0] {
            ScalarValue::Integer(n) => n,
            ref other => panic!("expected a count, got {other:?}"),
        }
    }

    /// The row keys under the prefix of `domain`.
    async fn row_keys(rel: &RelEngine, domain: &str) -> Vec<Vec<u8>> {
        let prefix = rel.get_domain(domain).unwrap().system_prefix;
        rel.engine().scan_keys(&keys::row_domain_prefix(&prefix)).await.unwrap()
    }

    // A reader running between the yields of an import finds no table or
    // the table with all of its rows.
    #[test]
    fn import_atomic_rel_readers_see_no_table_or_all_rows() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let importer = Arc::clone(&rel);
            let import = compio::runtime::spawn(async move { import(&importer, "default", wide_csv(2000)).await });
            let (mut counts, mut polls) = (Vec::new(), 0);
            while !import.is_finished() {
                if rel.get_object("default", "t").is_ok() {
                    counts.push(count_rows(&rel).await);
                    counts.dedup();
                }
                polls += 1;
                tokio::task::yield_now().await;
            }
            assert_eq!(import.await.unwrap().unwrap().imported, 2000);
            assert!(polls > 5, "the import yields");
            assert!(counts.iter().all(|count| *count == 2000), "{counts:?}");
            assert_eq!(count_rows(&rel).await, 2000);
        })
    }

    // A table created under the same name before the import writes stays as
    // it is, and the import fails.
    #[test]
    fn import_atomic_rel_name_taken_meanwhile_fails_the_import() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let (hook, import) = park_import(&rel, "default", wide_csv(700)).await;
            rel.execute("default", "CREATE TABLE t (own INTEGER PRIMARY KEY)", &[]).await.unwrap();
            hook.release.notify_one();
            let err = import.await.unwrap().unwrap_err();
            assert!(matches!(err, RelStoreError::TableAlreadyExists { .. }), "got: {err}");

            let (columns, rows) = select_all(&rel, "SELECT * FROM t").await;
            assert_eq!(columns, [("own".to_string(), ColumnType::Integer)]);
            assert!(rows.is_empty());
            assert!(row_keys(&rel, "default").await.is_empty());
        })
    }

    // The table limit holds when the import writes, too.
    #[test]
    fn import_atomic_rel_table_limit_reached_meanwhile_fails_the_import() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine_with(RelStoreConfig { max_tables_per_domain: 1, ..Default::default() }).await;
            let (hook, import) = park_import(&rel, "default", wide_csv(700)).await;
            rel.execute("default", "CREATE TABLE other (id INTEGER PRIMARY KEY)", &[]).await.unwrap();
            hook.release.notify_one();
            let err = import.await.unwrap().unwrap_err();
            assert!(matches!(err, RelStoreError::LimitExceeded { max: 1, .. }), "got: {err}");
            assert!(rel.get_object("default", "t").is_err());
            assert!(row_keys(&rel, "default").await.is_empty());
        })
    }

    // A domain deleted before the import writes stays "being deleted" until
    // the import ended, and keeps nothing of it.
    #[test]
    fn import_atomic_rel_deleted_domain_waits_for_the_import() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            rel.create_domain("doomed").await.unwrap();
            let prefix = rel.get_domain("doomed").unwrap().system_prefix;
            let (hook, import) = park_import(&rel, "doomed", wide_csv(700)).await;
            rel.delete_domain("doomed").await.unwrap();
            let purger = RelDomainPurger::new(Arc::clone(&rel), 1000);
            purger.purge_tick().await.unwrap();
            purger.purge_tick().await.unwrap();
            let state = rel.get_domain_any("doomed").map(|d| d.state);
            assert_eq!(state, Some(RelDomainState::Deleting));

            hook.release.notify_one();
            let err = import.await.unwrap().unwrap_err();
            assert!(matches!(err, RelStoreError::DomainDeleting(_)), "got: {err}");
            purger.purge_tick().await.unwrap();
            assert!(rel.get_domain_any("doomed").is_none());
            let catalog = [b"CAT:", prefix.as_slice(), b":"].concat();
            for family in [keys::row_domain_prefix(&prefix), catalog] {
                assert!(rel.engine().scan_keys(&family).await.unwrap().is_empty());
            }
        })
    }

    // A dropped request leaves neither table nor rows nor a reserved id; the
    // same import then succeeds.
    #[test]
    fn import_atomic_rel_dropped_request_leaves_nothing() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let prefix = rel.get_domain("default").unwrap().system_prefix;
            let hook = rel.park_next_import();
            let mut request = Box::pin(import(&rel, "default", wide_csv(700)));
            tokio::select! {
                _ = &mut request => panic!("the import must park"),
                _ = hook.reached.notified() => {}
            }
            assert!(rel.catalog().is_id_reserved(&prefix, 1));
            drop(request);

            assert!(rel.get_object("default", "t").is_err());
            assert!(!rel.catalog().is_id_reserved(&prefix, 1));
            assert!(row_keys(&rel, "default").await.is_empty());
            assert_eq!(import(&rel, "default", wide_csv(700)).await.unwrap().imported, 700);
            assert_eq!(count_rows(&rel).await, 700);
        })
    }

    // An orphan sweep that began before the import wrote its table spares
    // the rows.
    #[test]
    fn import_atomic_rel_sweep_in_progress_spares_the_rows() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let (hook, import) = park_import(&rel, "default", wide_csv(700)).await;
            let sweep_hook = Arc::new(TestHook::default());
            *rel.sweep_parked.lock() = Some(Arc::clone(&sweep_hook));
            let purger = RelDomainPurger::new(Arc::clone(&rel), 1000);
            let mut sweep = compio::runtime::spawn(async move { purger.purge_tick().await });
            sweep_hook.reached_by(&mut sweep).await;

            hook.release.notify_one();
            assert_eq!(import.await.unwrap().unwrap().imported, 700);
            sweep_hook.release.notify_one();
            sweep.await.unwrap().unwrap();
            assert_eq!(count_rows(&rel).await, 700);
        })
    }

    // The counters of created tables and inserted rows move with the write,
    // not before it.
    #[test]
    fn test_import_counts_after_its_write() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let counters = || {
                let system = &rel.metrics.system;
                let load = |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Relaxed);
                (load(&system.rel_ddl_create_total), load(&system.rel_dml_statements_insert_total))
            };
            let (created, inserted) = counters();
            let (hook, parked) = park_import(&rel, "default", wide_csv(700)).await;
            assert_eq!(counters(), (created, inserted));
            rel.engine().resources().block_for_test(false, false);
            hook.release.notify_one();
            assert!(parked.await.unwrap().is_err());
            assert_eq!(counters(), (created, inserted));

            rel.engine().resources().unblock_for_test();
            import(&rel, "default", wide_csv(700)).await.unwrap();
            assert_eq!(counters(), (created + 1, inserted + 700));
            assert_eq!(rel.metrics.rel_catalog_objects("default"), Some(1));
        })
    }

    #[test]
    fn calendar_date_import_infers_text_for_a_column_with_an_invalid_date() {
        crate::core::engine_runtime::block_on(async {
            let (rel, _dir) = make_engine().await;
            let body = Bytes::from_static(b"d\n2026-02-28T10:00:00Z\n2026-02-31T10:00:00Z\n");
            let result =
                rel.create_table_from_file("default", "imp", FileFormat::Csv, true, None, body).await.unwrap();
            assert_eq!((result.imported, result.failed), (2, 0));
            let d = result.columns.iter().find(|c| c.name == "d").unwrap();
            assert_eq!(d.col_type, ColumnType::Text);
            let (_, rows) = select_all(&rel, "SELECT d FROM imp ORDER BY _row").await;
            let text = |s: &str| vec![ScalarValue::Text(s.to_string())];
            assert_eq!(rows, [text("2026-02-28T10:00:00Z"), text("2026-02-31T10:00:00Z")]);

            let body = Bytes::from_static(b"d\n2024-02-29T10:00:00Z\n");
            let result =
                rel.create_table_from_file("default", "imp2", FileFormat::Csv, true, None, body).await.unwrap();
            let d = result.columns.iter().find(|c| c.name == "d").unwrap();
            assert_eq!(d.col_type, ColumnType::Timestamp);
        })
    }
}

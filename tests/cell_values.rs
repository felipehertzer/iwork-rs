//! A table's values read without the rest of each cell (`Document::table_summaries`,
//! `Document::cell_values`, `Document::visit_cell_values`): the same tables, and the same cells
//! in the same order, as `Document::tables` reads.

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use iwork::{CellValue, Document, Kind, Package, TableInfo};

/// What the lean read must agree with: each table's place and size, and its cells' positions and
/// values, as `tables` has them.
fn agree(document: &Document, label: &str) {
    let tables = document.tables();
    let summaries = document.table_summaries();
    assert_eq!(summaries.len(), tables.len(), "{label}: tables");
    for (summary, table) in summaries.iter().zip(&tables) {
        assert_eq!(
            (
                summary.identifier,
                summary.model,
                &summary.name,
                &summary.sheet,
                summary.rows,
                summary.columns
            ),
            (
                table.identifier,
                table.model,
                &table.name,
                &table.sheet,
                table.rows,
                table.columns
            ),
            "{label}: table {}",
            table.name
        );
        let values = document.cell_values(summary);
        assert_eq!(
            values.cells,
            cells(table),
            "{label}: cells of {}",
            table.name
        );
        assert_eq!(
            values.problems, table.problems,
            "{label}: problems of {}",
            table.name
        );
        // As the apps write a table, the tiles keep its cells in row-major order already.
        let mut visited = Vec::new();
        let problems = document.visit_cell_values(summary, |row, column, value| {
            visited.push((row, column, value));
            ControlFlow::Continue(())
        });
        assert_eq!(
            visited, values.cells,
            "{label}: visited cells of {}",
            table.name
        );
        assert_eq!(
            problems, values.problems,
            "{label}: visited problems of {}",
            table.name
        );
    }
}

fn cells(table: &TableInfo) -> Vec<(usize, usize, CellValue)> {
    table
        .cells()
        .iter()
        .map(|cell| (cell.row, cell.column, cell.value.clone()))
        .collect()
}

/// A Numbers document with a value of every plain type, some rows and columns left empty between
/// them, saved and read back as an upload would be.
#[test]
fn every_kind_of_value_reads_back_as_tables_reads_it() {
    let mut document = Document::new(Kind::Numbers).expect("a document");
    let table = document.tables().into_iter().next().expect("a table");
    document
        .table_mut(table.identifier)
        .expect("the table")
        .set_cells([
            (0, 0, CellValue::from("Name")),
            (0, 1, CellValue::from("Joined")),
            (0, 3, CellValue::from("Active")),
            (1, 0, CellValue::from("Ann Lee")),
            (1, 1, CellValue::Date(786_240_000.0)),
            (1, 2, CellValue::from(1_240)),
            (1, 3, CellValue::from(true)),
            (4, 0, CellValue::from("Bo Chan")),
            (4, 2, CellValue::from(2.5)),
            (4, 4, CellValue::Duration(5_400.0)),
        ])
        .expect("the cells");
    let path =
        std::env::temp_dir().join(format!("iwork-cell-values-{}.numbers", std::process::id()));
    document.save(&path).expect("saved");
    let saved = Document::open(&path).expect("read back");
    let _ = std::fs::remove_file(&path);

    agree(&saved, "generated");
    let summary = saved.table_summaries().into_iter().next().expect("a table");
    let values = saved.cell_values(&summary).cells;
    assert_eq!(values.len(), 10);
    assert_eq!(values[0], (0, 0, CellValue::Text("Name".to_owned())));
    assert_eq!(values[9].0, 4);
    assert!(
        values
            .windows(2)
            .all(|pair| (pair[0].0, pair[0].1) < (pair[1].0, pair[1].1)),
        "row-major"
    );
}

fn fixtures() -> Vec<PathBuf> {
    let dir = std::env::var("IWORK_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures"));
    let mut found = Vec::new();
    let mut pending = vec![dir];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "numbers")
            {
                found.push(path);
            } else if path.is_dir() {
                pending.push(path);
            }
        }
    }
    found.retain(|path| Package::read(path).is_ok_and(|package| !package.is_encrypted()));
    found.sort();
    found
}

/// Every Numbers document in the fixtures (`IWORK_FIXTURES`), read both ways.
#[test]
fn every_fixture_reads_the_same_values_both_ways() {
    let fixtures = fixtures();
    if fixtures.is_empty() {
        eprintln!("no Numbers fixtures: set IWORK_FIXTURES to check real documents");
    }
    for path in fixtures {
        let document = Document::open(&path).expect("a document");
        agree(&document, &path.display().to_string());
    }
}

/// A visit stops where its visitor breaks: nothing after that cell is read.
#[test]
fn a_visit_stops_where_its_visitor_breaks() {
    let mut document = Document::new(Kind::Numbers).expect("a document");
    let table = document.tables().into_iter().next().expect("a table");
    let cells: Vec<(usize, usize, CellValue)> = (0..5)
        .map(|row| (row, 0, CellValue::from(format!("row {row}"))))
        .collect();
    document
        .table_mut(table.identifier)
        .expect("the table")
        .set_cells(cells)
        .expect("the cells");
    let summary = document
        .table_summaries()
        .into_iter()
        .next()
        .expect("a table");
    let mut visited = 0;

    document.visit_cell_values(&summary, |_, _, _| {
        visited += 1;
        if visited == 3 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });

    assert_eq!(visited, 3);
}

//! The part of github.com/loadoff/excl (v0.0.0-20171207172601-c6a9e4c4b4c4, MIT License,
//! Copyright (c) 2016 YuIwasaki) that tbls uses: `Create`, `OpenSheet`, `GetRow`,
//! `SetString`/`SetNumber`/`SetFormula`, `SetFont(Font{Bold: true})`, thin `SetBorder`,
//! `SetColWidth` and `Save`, kept in memory instead of excl's temporary directory.
//!
//! What excl does on disk and the port does in memory:
//! - Every part starts as a fixed text that excl parses into its `Tag` tree and encodes back
//!   with `encoding/xml` (self-closing tags become `<x></x>`, namespace attributes survive
//!   unchanged); the texts below are those round-tripped forms, as Go writes them.
//! - A sheet is written when it is closed (rows, then their cells sorted by column; styles of
//!   changed cells are registered first, in insertion order). Opening a sheet again (a name
//!   with the same `strings.ToLower(NFKC(name))` key) parses that file back: rows, cells,
//!   attributes, values and column widths come back unchanged, while each cell's pending
//!   style is dropped and its style index is read from `s`. [`Sheet::reopen`] does that.
//! - `SetFont` and `SetBorder` append a new font/border on every call; `SetStyle` reuses an
//!   identical `cellXfs` entry, else appends one.
//! - Relationship ids are `"rId" + time.Now().Format("060102030405.000")` without the dot,
//!   then a random base-36 `uint64`; they are generated the same way (UTC clock).

use crate::goxml;

/// excl `ColStringPosition`.
pub fn col_string(num: usize) -> String {
    const AZ: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if num == 0 {
        // Go indexes atoz[-1] and panics; tbls never asks for column 0.
        return String::new();
    }
    if num <= 26 {
        return char::from(AZ[num - 1]).to_string();
    }
    let mut s = col_string((num - 1) / 26);
    s.push(char::from(AZ[(num - 1) % 26]));
    s
}

/// The fields of excl's `Style` that tbls can make non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
struct Style {
    font_id: usize,
    border_id: usize,
}

#[derive(Debug, Clone)]
enum Value {
    None,
    /// `<v>`: a shared string index or a number.
    V(String),
    /// `<f>`: a formula.
    F(String),
}

#[derive(Debug, Clone)]
struct Cell {
    col: usize,
    /// The `<c>` attributes in order (`r`, then `t`/`s` as excl sets them).
    attrs: Vec<(&'static str, String)>,
    value: Value,
    style_index: usize,
    style: Option<Style>,
    changed: bool,
}

impl Cell {
    fn set_attr(&mut self, name: &'static str, val: String) {
        if let Some(a) = self.attrs.iter_mut().find(|(n, _)| *n == name) {
            a.1 = val;
        } else {
            self.attrs.push((name, val));
        }
    }

    fn delete_attr(&mut self, name: &str) {
        if let Some(i) = self.attrs.iter().position(|(n, _)| *n == name) {
            self.attrs.remove(i);
        }
    }
}

#[derive(Debug, Clone)]
struct Row {
    id: usize,
    cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq)]
struct ColInfo {
    min: i64,
    max: i64,
    style: String,
    width: f64,
    custom_width: bool,
}

/// A worksheet.
#[derive(Debug)]
pub struct Sheet {
    name: String,
    key: String,
    rows: Vec<Row>,
    col_infos: Vec<ColInfo>,
    /// The file name under `xl/worksheets/`.
    file: String,
    /// The XML written at the last close.
    written: Option<String>,
    opened: bool,
}

/// excl's `Styles`, reduced to what tbls adds: bold fonts and thin borders.
#[derive(Debug, Default)]
struct Styles {
    bold_fonts: usize,
    thin_borders: usize,
    /// `cellXfs` after the initial `<xf/>` (index 0, all zero).
    xfs: Vec<Style>,
    /// The first index of each style in `xfs` (excl scans the list; same answer).
    first: std::collections::HashMap<Style, usize>,
}

impl Styles {
    fn get(&self, index: usize) -> Option<Style> {
        if index == 0 {
            Some(Style::default())
        } else {
            self.xfs.get(index - 1).copied()
        }
    }

    /// `SetStyle`: an existing identical entry, else a new one.
    fn set_style(&mut self, s: Style) -> usize {
        if s == Style::default() {
            return 0;
        }
        if let Some(&i) = self.first.get(&s) {
            return i;
        }
        self.xfs.push(s);
        self.first.insert(s, self.xfs.len());
        self.xfs.len()
    }

    fn xml(&self) -> String {
        let mut o = String::with_capacity(200 + 300 * self.xfs.len());
        o.push_str(XML_HEADER);
        o.push_str(STYLES_OPEN);
        o.push_str("<fonts><font></font>");
        for _ in 0..self.bold_fonts {
            o.push_str("<font><b></b></font>");
        }
        o.push_str("</fonts>");
        o.push_str("<fills><fill><patternFill patternType=\"none\"></patternFill></fill><fill><patternFill patternType=\"gray125\"></patternFill></fill></fills>");
        o.push_str("<borders><border></border>");
        for _ in 0..self.thin_borders {
            o.push_str("<border><left style=\"thin\"></left><right style=\"thin\"></right><top style=\"thin\"></top><bottom style=\"thin\"></bottom></border>");
        }
        o.push_str("</borders>");
        o.push_str("<cellStyleXfs><xf></xf></cellStyleXfs><cellXfs><xf></xf>");
        for s in &self.xfs {
            o.push_str(&format!(
                "<xf numFmtId=\"0\" fontId=\"{}\" fillId=\"0\" borderId=\"{}\" xfId=\"0\"",
                s.font_id, s.border_id
            ));
            if s.font_id != 0 {
                o.push_str(" applyFont=\"1\"");
            }
            if s.border_id != 0 {
                o.push_str(" applyBorder=\"1\"");
            }
            o.push_str("></xf>");
        }
        o.push_str("</cellXfs></styleSheet>");
        o
    }
}

const XML_HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
const STYLES_OPEN: &str = "<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" mc:Ignorable=\"x14ac x16r2\" xmlns:x14ac=\"http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac\" xmlns:x16r2=\"http://schemas.microsoft.com/office/spreadsheetml/2015/02/main\">";
const WORKSHEET_OPEN: &str = "<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" mc:Ignorable=\"x14ac\" xmlns:x14ac=\"http://schemas.microsoft.com/office/spreadsheetml/2009/9/ac\"><sheetViews><sheetView workbookViewId=\"0\"></sheetView></sheetViews>";
const WORKBOOK_OPEN: &str = "<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\" xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\" mc:Ignorable=\"x15\" xmlns:x15=\"http://schemas.microsoft.com/office/spreadsheetml/2010/11/main\">";
const ROOT_RELS: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>";
const THEME1: &str = include_str!("theme1.xml");
const WORKSHEET_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/";

/// A cell reference returned by the setters, for the chained `SetFont`/`SetBorder`.
#[derive(Debug, Clone, Copy)]
pub struct CellRef {
    sheet: usize,
    row: usize,
    cell: usize,
}

/// excl's `Workbook` (from `Create`).
#[derive(Debug)]
pub struct Workbook {
    sheets: Vec<Sheet>,
    /// (Id, Type suffix, Target) after the fixed styles/theme relationships.
    rels: Vec<(String, &'static str, String)>,
    shared: Vec<String>,
    styles: Styles,
    ids: IdSource,
}

impl Default for Workbook {
    fn default() -> Self {
        Self::create()
    }
}

impl Workbook {
    /// `excl.Create()`: the sharedStrings relationship is added when the workbook opens.
    pub fn create() -> Self {
        let mut ids = IdSource::new();
        let rels = vec![(ids.next(), "sharedStrings", "sharedStrings.xml".to_string())];
        Workbook {
            sheets: Vec::new(),
            rels,
            shared: Vec::new(),
            styles: Styles::default(),
            ids,
        }
    }

    /// `OpenSheet(name)`: the sheet whose key matches, opened again, or a new sheet.
    /// Returns its index. Errors only when the key cannot be computed like Go's.
    pub fn open_sheet(&mut self, name: &str) -> schema_rs::Result<usize> {
        if crate::fold::uncertain(name) {
            return Err(schema_rs::Error::Unsupported(format!(
                "sheet name {name:?} holds a character whose NFKC/lowercase key differs between Go and Rust"
            )));
        }
        // ADR-018: Go's NFKC passes bytes that are not UTF-8 through and `strings.ToLower`
        // turns each into U+FFFD, so `a\xc3`, `a\xff` and `a\u{fffd}` share one sheet.
        let key = crate::fold::key(&schema_rs::gostr::go_lossy(name));
        if let Some(i) = self.sheets.iter().position(|s| s.key == key) {
            self.sheets[i].reopen();
            return Ok(i);
        }
        // getSheetMaxIndex: sheets are only ever added, as sheet1.xml, sheet2.xml, ...
        let file = format!("sheet{}.xml", self.sheets.len() + 1);
        let id = self.ids.next();
        self.rels
            .push((id, "worksheet", format!("worksheets/{file}")));
        self.sheets.push(Sheet {
            name: name.to_string(),
            key,
            rows: Vec::new(),
            col_infos: Vec::new(),
            file,
            written: None,
            opened: true,
        });
        Ok(self.sheets.len() - 1)
    }

    /// `Sheet.Close()`: registers the styles of changed cells and writes the sheet.
    pub fn close_sheet(&mut self, sheet: usize) {
        let Some(sh) = self.sheets.get_mut(sheet) else {
            return;
        };
        if !sh.opened {
            return;
        }
        // OutputAll: resetStyleIndex per row (cells in insertion order), then encode the row
        // with its cells sorted by column.
        let mut xml = String::new();
        xml.push_str(WORKSHEET_OPEN);
        if !sh.col_infos.is_empty() {
            xml.push_str("<cols>");
            for c in &sh.col_infos {
                xml.push_str(&format!("<col min=\"{}\" max=\"{}\"", c.min, c.max));
                if !c.style.is_empty() {
                    xml.push_str(" style=\"");
                    goxml::attr(&mut xml, &c.style);
                    xml.push('"');
                }
                if c.custom_width || c.width != -1.0 {
                    xml.push_str(&format!(" width=\"{}\"", go_float(c.width)));
                    if c.custom_width {
                        xml.push_str(" customWidth=\"1\"");
                    }
                }
                xml.push_str("></col>");
            }
            xml.push_str("</cols>");
        }
        xml.push_str("<sheetData>");
        for row in &mut sh.rows {
            for cell in &mut row.cells {
                if cell.changed {
                    let style = cell.style.unwrap_or_default();
                    let index = self.styles.set_style(style);
                    cell.set_attr("s", index.to_string());
                }
            }
            row.cells.sort_by_key(|c| c.col);
            xml.push_str(&format!("<row r=\"{}\">", row.id));
            for cell in &row.cells {
                xml.push_str("<c");
                for (n, v) in &cell.attrs {
                    xml.push(' ');
                    xml.push_str(n);
                    xml.push_str("=\"");
                    goxml::attr(&mut xml, v);
                    xml.push('"');
                }
                xml.push('>');
                match &cell.value {
                    Value::None => {}
                    Value::V(v) => {
                        xml.push_str("<v>");
                        goxml::char_data(&mut xml, v);
                        xml.push_str("</v>");
                    }
                    Value::F(f) => {
                        xml.push_str("<f>");
                        goxml::char_data(&mut xml, f);
                        xml.push_str("</f>");
                    }
                }
                xml.push_str("</c>");
            }
            xml.push_str("</row>");
        }
        xml.push_str("</sheetData></worksheet>");
        sh.written = Some(xml);
        sh.opened = false;
    }

    fn cell_mut(&mut self, r: CellRef) -> Option<&mut Cell> {
        self.sheets
            .get_mut(r.sheet)?
            .rows
            .get_mut(r.row)?
            .cells
            .get_mut(r.cell)
    }

    /// `sheet.GetRow(rowNo).GetCell(colNo)`.
    fn get_cell(&mut self, sheet: usize, row_no: usize, col_no: usize) -> Option<CellRef> {
        let sh = self.sheets.get_mut(sheet)?;
        // GetRow
        let mut found = None;
        for (i, row) in sh.rows.iter().enumerate() {
            if row.id == row_no {
                found = Some(i);
                break;
            }
            if row.id > row_no {
                break;
            }
        }
        let ri = match found {
            Some(i) => i,
            None => {
                let at = sh
                    .rows
                    .iter()
                    .position(|r| r.id > row_no)
                    .unwrap_or(sh.rows.len());
                sh.rows.insert(
                    at,
                    Row {
                        id: row_no,
                        cells: Vec::new(),
                    },
                );
                at
            }
        };
        let row = &mut sh.rows[ri];
        // GetCell: searched from the last cell, stopping at a lower column.
        for (i, cell) in row.cells.iter().enumerate().rev() {
            if cell.col == col_no {
                return Some(CellRef {
                    sheet,
                    row: ri,
                    cell: i,
                });
            }
            if cell.col < col_no {
                break;
            }
        }
        let mut attrs = vec![("r", format!("{}{}", col_string(col_no), row.id))];
        // getStyleNo: no column style is ever set by tbls (only widths).
        if let Some(style) = style_no(&sh.col_infos, col_no) {
            attrs.push(("s", style));
        }
        let style_index = attrs
            .iter()
            .find(|(n, _)| *n == "s")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        row.cells.push(Cell {
            col: col_no,
            attrs,
            value: Value::None,
            style_index,
            style: None,
            changed: false,
        });
        Some(CellRef {
            sheet,
            row: ri,
            cell: row.cells.len() - 1,
        })
    }

    /// `row.SetString(val, colNo)`.
    pub fn set_string(&mut self, sheet: usize, row: usize, col: usize, val: &str) -> CellRef {
        let r = self.get_cell(sheet, row, col);
        let index = self.shared.len();
        self.shared.push(val.to_string());
        let r = r.unwrap_or(CellRef {
            sheet,
            row: usize::MAX,
            cell: 0,
        });
        if let Some(c) = self.cell_mut(r) {
            c.value = Value::V(index.to_string());
            c.set_attr("t", "s".to_string());
        }
        r
    }

    /// `row.SetNumber(val, colNo)` for an `int`.
    pub fn set_number(&mut self, sheet: usize, row: usize, col: usize, val: i64) -> CellRef {
        let r = self.get_cell(sheet, row, col).unwrap_or(CellRef {
            sheet,
            row: usize::MAX,
            cell: 0,
        });
        if let Some(c) = self.cell_mut(r) {
            c.value = Value::V(val.to_string());
            c.delete_attr("t");
        }
        r
    }

    /// `row.SetFormula(val, colNo)`.
    pub fn set_formula(&mut self, sheet: usize, row: usize, col: usize, val: &str) -> CellRef {
        let r = self.get_cell(sheet, row, col).unwrap_or(CellRef {
            sheet,
            row: usize::MAX,
            cell: 0,
        });
        if let Some(c) = self.cell_mut(r) {
            c.value = Value::F(val.to_string());
            c.delete_attr("t");
        }
        r
    }

    /// `cell.GetStyle()`: the pending style, initialised from the registered one.
    fn pending_style(&mut self, r: CellRef) -> Option<&mut Style> {
        let index = self.cell_mut(r)?.style_index;
        let base = self.styles.get(index).unwrap_or_default();
        let c = self.cell_mut(r)?;
        Some(c.style.get_or_insert(base))
    }

    /// `cell.SetFont(excl.Font{Bold: true})`.
    pub fn set_bold(&mut self, r: CellRef) {
        self.styles.bold_fonts += 1;
        let id = self.styles.bold_fonts;
        if let Some(s) = self.pending_style(r) {
            s.font_id = id;
        }
        if let Some(c) = self.cell_mut(r) {
            c.changed = true;
        }
    }

    /// `cell.SetBorder` with a thin left/right/top/bottom border.
    pub fn set_thin_border(&mut self, r: CellRef) {
        self.styles.thin_borders += 1;
        let id = self.styles.thin_borders;
        if let Some(s) = self.pending_style(r) {
            s.border_id = id;
        }
        if let Some(c) = self.cell_mut(r) {
            c.changed = true;
        }
    }

    /// `sheet.SetColWidth(width, colNo)`.
    pub fn set_col_width(&mut self, sheet: usize, width: f64, col_no: i64) {
        let Some(sh) = self.sheets.get_mut(sheet) else {
            return;
        };
        let infos = &mut sh.col_infos;
        for i in 0..infos.len() {
            let mut info = infos[i].clone();
            if info.min == col_no && col_no == info.max {
                infos[i].width = width;
                infos[i].custom_width = true;
                return;
            } else if info.min == col_no {
                info.width = width;
                info.max = col_no;
                info.custom_width = true;
                infos[i].min += 1;
                let at = if i > 0 { i - 1 } else { 0 };
                infos.insert(at, info);
                return;
            } else if info.max == col_no {
                infos[i].max -= 1;
                info.width = width;
                info.min = col_no;
                info.custom_width = true;
                infos.insert(i + 1, info);
                return;
            } else if info.min < col_no && col_no < info.max {
                let mut before = info.clone();
                let mut after = info.clone();
                before.max = col_no - 1;
                after.min = col_no + 1;
                info.width = width;
                info.min = col_no;
                info.max = col_no;
                info.custom_width = true;
                infos.splice(i..=i, [before, info, after]);
                return;
            } else if info.min > col_no {
                info.width = width;
                info.min = col_no;
                info.max = col_no;
                info.custom_width = true;
                infos.insert(i, info);
                return;
            }
        }
        infos.push(ColInfo {
            min: col_no,
            max: col_no,
            style: String::new(),
            width,
            custom_width: true,
        });
    }

    /// `Workbook.Save(path)` up to the zip: every part, in the order `getFiles` lists the
    /// temporary directory (names sorted per directory).
    pub fn save(mut self) -> schema_rs::Result<Vec<u8>> {
        for i in 0..self.sheets.len() {
            self.close_sheet(i);
        }
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        // [Content_Types].xml
        let mut ct = String::new();
        ct.push_str(XML_HEADER);
        ct.push_str("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"></Default><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"></Override><Override PartName=\"/xl/styles.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml\"></Override><Override PartName=\"/xl/theme/theme1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.theme+xml\"></Override><Override PartName=\"/xl/sharedStrings.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml\"></Override>");
        for s in &self.sheets {
            ct.push_str(&format!(
                "<Override PartName=\"/xl/worksheets/{}\" ContentType=\"{WORKSHEET_TYPE}\"></Override>",
                s.file
            ));
        }
        ct.push_str("</Types>");
        files.push(("[Content_Types].xml".into(), ct.into_bytes()));
        files.push(("_rels/.rels".into(), ROOT_RELS.as_bytes().to_vec()));
        // xl/_rels/workbook.xml.rels
        let mut rels = String::new();
        rels.push_str(XML_HEADER);
        rels.push_str("<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles\" Target=\"styles.xml\"></Relationship><Relationship Id=\"rId2\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme\" Target=\"theme/theme1.xml\"></Relationship>");
        for (id, ty, target) in &self.rels {
            rels.push_str("<Relationship Id=\"");
            goxml::attr(&mut rels, id);
            rels.push_str("\" Type=\"");
            rels.push_str(REL_NS);
            rels.push_str(ty);
            rels.push_str("\" Target=\"");
            goxml::attr(&mut rels, target);
            rels.push_str("\"></Relationship>");
        }
        rels.push_str("</Relationships>");
        files.push(("xl/_rels/workbook.xml.rels".into(), rels.into_bytes()));
        // xl/sharedStrings.xml
        let mut ss = String::new();
        ss.push_str(XML_HEADER);
        ss.push_str("<sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        for t in &self.shared {
            let b = t.as_bytes();
            if !b.is_empty() && (b[0] == b' ' || b[b.len() - 1] == b' ') {
                ss.push_str("<si><t xml:space=\"preserve\">");
            } else {
                ss.push_str("<si><t>");
            }
            goxml::excl_escape(&mut ss, t);
            ss.push_str("</t></si>");
        }
        ss.push_str("</sst>");
        files.push(("xl/sharedStrings.xml".into(), ss.into_bytes()));
        files.push(("xl/styles.xml".into(), self.styles.xml().into_bytes()));
        files.push(("xl/theme/theme1.xml".into(), THEME1.as_bytes().to_vec()));
        // xl/workbook.xml
        let mut wb = String::new();
        wb.push_str(XML_HEADER);
        wb.push_str(WORKBOOK_OPEN);
        wb.push_str("<sheets>");
        for (i, s) in self.sheets.iter().enumerate() {
            wb.push_str("<sheet name=\"");
            goxml::attr(&mut wb, &s.name);
            wb.push_str(&format!("\" sheetId=\"{}\" r:id=\"", i + 1));
            // rels[0] is sharedStrings; sheet i is rels[i + 1].
            if let Some((id, _, _)) = self.rels.get(i + 1) {
                goxml::attr(&mut wb, id);
            }
            wb.push_str("\"></sheet>");
        }
        wb.push_str("</sheets></workbook>");
        files.push(("xl/workbook.xml".into(), wb.into_bytes()));
        let mut sheets: Vec<(String, Vec<u8>)> = self
            .sheets
            .iter_mut()
            .map(|s| {
                (
                    format!("xl/worksheets/{}", s.file),
                    s.written.take().unwrap_or_default().into_bytes(),
                )
            })
            .collect();
        // ioutil.ReadDir order.
        sheets.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        files.extend(sheets);
        // ADR-018: text that is not UTF-8 (escapes inside a `schema_rs::gostr::Scope`) is
        // written as Go's bytes.
        let files: Vec<_> = files
            .into_iter()
            .map(|(n, b)| (n, schema_rs::gostr::unescape_buffer(b)))
            .collect();
        crate::zip::write(&files)
    }
}

impl Sheet {
    /// `OpenSheet` on a written sheet: excl parses the file back. The pending styles are
    /// dropped and each cell's style index comes from its `s` attribute.
    fn reopen(&mut self) {
        if self.opened {
            return;
        }
        for row in &mut self.rows {
            for c in &mut row.cells {
                c.style = None;
                c.changed = false;
                c.style_index = c
                    .attrs
                    .iter()
                    .find(|(n, _)| *n == "s")
                    .and_then(|(_, v)| v.parse().ok())
                    .unwrap_or(0);
            }
        }
        self.written = None;
        self.opened = true;
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

/// excl `getStyleNo`.
fn style_no(infos: &[ColInfo], col: usize) -> Option<String> {
    let col = i64::try_from(col).ok()?;
    for s in infos {
        if s.min <= 0 || s.max <= 0 {
            continue;
        }
        if s.min <= col && s.max >= col {
            return if s.style.is_empty() {
                None
            } else {
                Some(s.style.clone())
            };
        }
    }
    None
}

/// `fmt.Sprint(float64)` (`%v`, shortest `%g` with exponent at < 1e-4 or >= 1e21) for the
/// widths tbls sets (10).
fn go_float(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 {
        format!("{f:.0}")
    } else {
        format!("{f}")
    }
}

/// Relationship ids as excl makes them: `rId` + yymmddhhmmss + milliseconds + a random
/// `uint64` in base 36.
#[derive(Debug)]
struct IdSource {
    state: std::collections::hash_map::RandomState,
    counter: u64,
}

impl IdSource {
    fn new() -> Self {
        IdSource {
            state: std::collections::hash_map::RandomState::new(),
            counter: 0,
        }
    }

    fn next(&mut self) -> String {
        use std::hash::BuildHasher;
        self.counter += 1;
        let n = self.state.hash_one(self.counter);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let secs = now.as_secs();
        let ms = now.subsec_millis();
        let days = i64::try_from(secs / 86_400).unwrap_or(0);
        let rem = secs % 86_400;
        let (y, m, d) = civil(days);
        format!(
            "rId{:02}{:02}{:02}{:02}{:02}{:02}{:03}{}",
            y.rem_euclid(100),
            m,
            d,
            rem / 3600,
            (rem / 60) % 60,
            rem % 60,
            ms,
            base36(n)
        )
    }
}

/// Days since 1970-01-01 to (year, month, day), proleptic Gregorian.
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `strconv.FormatUint(n, 36)`.
fn base36(mut n: u64) -> String {
    const D: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if n == 0 {
        return "0".into();
    }
    let mut v = Vec::new();
    while n > 0 {
        v.push(D[usize::try_from(n % 36).unwrap_or(0)]);
        n /= 36;
    }
    v.reverse();
    String::from_utf8(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn columns() {
        assert_eq!(col_string(1), "A");
        assert_eq!(col_string(26), "Z");
        assert_eq!(col_string(27), "AA");
        assert_eq!(col_string(52), "AZ");
        assert_eq!(col_string(703), "AAA");
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_797), (2026, 12, 10));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }

    #[test]
    fn ids_have_go_shape() {
        let mut s = IdSource::new();
        let a = s.next();
        let b = s.next();
        assert_ne!(a, b);
        for id in [a, b] {
            let rest = id.strip_prefix("rId").unwrap_or("");
            assert!(rest.len() > 15 && rest.len() <= 28, "{id}");
            assert!(rest[..15].bytes().all(|c| c.is_ascii_digit()), "{id}");
            assert!(
                rest[15..]
                    .bytes()
                    .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()),
                "{id}"
            );
        }
        assert_eq!(base36(0), "0");
        assert_eq!(base36(u64::MAX), "3w5e11264sgsf");
    }

    #[test]
    fn col_width_merges() {
        let mut w = Workbook::create();
        let Ok(s) = w.open_sheet("a") else {
            panic!("open")
        };
        for c in [1, 2, 3, 1, 2] {
            w.set_col_width(s, 10.0, c);
        }
        assert_eq!(w.sheets[s].col_infos.len(), 3);
    }
}

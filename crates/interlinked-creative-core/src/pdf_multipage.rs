//! Ring-1 Sans-I/O multi-page PDF 1.7 COS document builder, parser, and round-trip validator.
//!
//! Emits complete ISO 32000-1 PDF 1.7 byte streams compatible with
//! [`crate::pdf_cos::append_incremental_update`], and parses untrusted PDF byte slices
//! fail-closed with cycle detection and resource bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::CreativeError;

/// Maximum number of pages permitted when building or parsing a multi-page PDF.
pub const MAX_PDF_PAGES: usize = 256;

/// Maximum accepted input size in bytes for [`parse_multipage_pdf_cos`].
pub const MAX_PDF_PARSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of text lines permitted on a single page in [`build_multipage_pdf_cos`].
pub const MAX_PDF_LINES_PER_PAGE: usize = 512;

const MAX_PAGES_TREE_DEPTH: usize = 64;
const PDF_HEADER: &[u8] = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n";
const FONT_OBJ_ID: u32 = 3;
const PAGES_ROOT_ID: u32 = 2;
const CATALOG_ID: u32 = 1;
const FIRST_PAGE_OBJ_ID: u32 = 4;

/// Specification for a single page passed to [`build_multipage_pdf_cos`].
#[derive(Debug, Clone, PartialEq)]
pub struct PdfPageSpec {
    pub width_pt: f64,
    pub height_pt: f64,
    pub title: String,
    pub text_lines: Vec<String>,
}

/// Parsed metadata, raw content stream, and extracted `Tj` text for one PDF page.
#[derive(Debug, Clone, PartialEq)]
pub struct PdfPageParsed {
    pub page_number: u32,
    pub object_id: u32,
    pub media_box: [f64; 4],
    pub content_stream: Vec<u8>,
    pub extracted_text: Vec<String>,
}

/// Parsed structure returned by [`parse_multipage_pdf_cos`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedMultipagePdf {
    pub page_count: usize,
    pub catalog_id: u32,
    pub pages_root_id: u32,
    pub pages: Vec<PdfPageParsed>,
    pub xref_count: usize,
    pub startxref: usize,
}

#[derive(Debug, Clone)]
struct RawIndirectObj {
    dict_bytes: Vec<u8>,
    stream: Option<Vec<u8>>,
}

/// Builds a complete ISO 32000-1 PDF 1.7 document from page specifications.
pub fn build_multipage_pdf_cos(pages: &[PdfPageSpec]) -> Result<Vec<u8>, CreativeError> {
    validate_page_specs(pages)?;

    let mut out = Vec::with_capacity(512 + pages.len() * 512);
    out.extend_from_slice(PDF_HEADER);

    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
    let mut kids = Vec::with_capacity(pages.len());
    for i in 0..pages.len() {
        let page_id = page_object_id(i)?;
        kids.push(format!("{page_id} 0 R"));
    }

    offsets.insert(CATALOG_ID, out.len());
    let catalog =
        format!("{CATALOG_ID} 0 obj\n<< /Type /Catalog /Pages {PAGES_ROOT_ID} 0 R >>\nendobj\n");
    out.extend_from_slice(catalog.as_bytes());

    offsets.insert(PAGES_ROOT_ID, out.len());
    let pages_dict = format!(
        "{PAGES_ROOT_ID} 0 obj\n<< /Type /Pages /Count {} /Kids [{}] >>\nendobj\n",
        pages.len(),
        kids.join(" ")
    );
    out.extend_from_slice(pages_dict.as_bytes());

    offsets.insert(FONT_OBJ_ID, out.len());
    let font_dict = format!(
        "{FONT_OBJ_ID} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    );
    out.extend_from_slice(font_dict.as_bytes());

    for (i, spec) in pages.iter().enumerate() {
        let page_id = page_object_id(i)?;
        let content_id = page_id
            .checked_add(1)
            .ok_or_else(|| CreativeError::InvalidPdf("object ID overflow".to_string()))?;

        let stream = build_page_content_stream(spec);
        offsets.insert(page_id, out.len());
        write_page_object(&mut out, page_id, content_id, spec.width_pt, spec.height_pt);

        offsets.insert(content_id, out.len());
        write_stream_object(&mut out, content_id, &stream);
    }

    let max_id = offsets.keys().copied().max().unwrap_or(FONT_OBJ_ID);
    let xref_offset = out.len();
    write_xref_and_trailer(&mut out, &offsets, max_id, xref_offset)?;
    Ok(out)
}

/// Parses a PDF 1.7 byte slice fail-closed, honoring incremental updates and cycle detection.
pub fn parse_multipage_pdf_cos(bytes: &[u8]) -> Result<ParsedMultipagePdf, CreativeError> {
    if bytes.len() > MAX_PDF_PARSE_BYTES {
        return Err(CreativeError::InvalidPdf(format!(
            "PDF exceeds maximum size of {MAX_PDF_PARSE_BYTES} bytes"
        )));
    }
    if !bytes.starts_with(b"%PDF-") {
        return Err(CreativeError::InvalidPdf(
            "missing %PDF- header".to_string(),
        ));
    }
    if !trim_ascii_end(bytes).ends_with(b"%%EOF") {
        return Err(CreativeError::InvalidPdf(
            "missing %%EOF marker".to_string(),
        ));
    }

    let xref_count = count_xref_sections(bytes);
    if xref_count == 0 {
        return Err(CreativeError::InvalidPdf("missing xref table".to_string()));
    }
    let startxref = find_valid_startxref(bytes)?;
    let objects = scan_indirect_objects(bytes)?;
    let catalog_id = find_latest_trailer_root(bytes)?;

    let catalog = objects
        .get(&catalog_id)
        .ok_or_else(|| CreativeError::InvalidPdf(format!("missing catalog object {catalog_id}")))?;
    if let Some(obj_type) = extract_dict_name(&catalog.dict_bytes, b"/Type")
        && obj_type != b"Catalog"
    {
        return Err(CreativeError::InvalidPdf(
            "root object /Type is not /Catalog".to_string(),
        ));
    }
    let pages_root_id = extract_dict_ref(&catalog.dict_bytes, b"/Pages")
        .ok_or_else(|| CreativeError::InvalidPdf("catalog missing /Pages ref".to_string()))?;

    let mut visited = BTreeSet::new();
    let mut pages = Vec::new();
    collect_pages(&objects, pages_root_id, None, 0, &mut visited, &mut pages)?;

    if pages.is_empty() {
        return Err(CreativeError::InvalidPdf(
            "PDF contains zero pages".to_string(),
        ));
    }

    Ok(ParsedMultipagePdf {
        page_count: pages.len(),
        catalog_id,
        pages_root_id,
        pages,
        xref_count,
        startxref,
    })
}

fn validate_page_specs(pages: &[PdfPageSpec]) -> Result<(), CreativeError> {
    if pages.is_empty() {
        return Err(CreativeError::InvalidPdf(
            "must specify at least one page".to_string(),
        ));
    }
    if pages.len() > MAX_PDF_PAGES {
        return Err(CreativeError::InvalidPdf(format!(
            "page count {} exceeds MAX_PDF_PAGES ({MAX_PDF_PAGES})",
            pages.len()
        )));
    }
    for (idx, page) in pages.iter().enumerate() {
        let valid_dims = page.width_pt.is_finite()
            && page.height_pt.is_finite()
            && page.width_pt > 0.0
            && page.height_pt > 0.0;
        if !valid_dims {
            return Err(CreativeError::InvalidPdf(format!(
                "page {} has invalid dimensions ({}, {})",
                idx + 1,
                page.width_pt,
                page.height_pt
            )));
        }
        if page.text_lines.len() > MAX_PDF_LINES_PER_PAGE {
            return Err(CreativeError::InvalidPdf(format!(
                "page {} has {} lines, exceeding MAX_PDF_LINES_PER_PAGE ({MAX_PDF_LINES_PER_PAGE})",
                idx + 1,
                page.text_lines.len()
            )));
        }
    }
    Ok(())
}

fn page_object_id(index: usize) -> Result<u32, CreativeError> {
    let offset = u32::try_from(index)
        .ok()
        .and_then(|v| v.checked_mul(2))
        .ok_or_else(|| CreativeError::InvalidPdf("page object ID overflow".to_string()))?;
    FIRST_PAGE_OBJ_ID
        .checked_add(offset)
        .ok_or_else(|| CreativeError::InvalidPdf("page object ID overflow".to_string()))
}

fn build_page_content_stream(spec: &PdfPageSpec) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + spec.text_lines.len() * 64);
    let top_y = (spec.height_pt - 50.0).max(12.0);
    out.extend_from_slice(b"BT\n/F1 12 Tf\n");

    let mut y = top_y;
    let mut first = true;
    if !spec.title.is_empty() {
        emit_tj_line(&mut out, &spec.title, y, first);
        first = false;
        y -= 18.0;
    }
    for line in &spec.text_lines {
        emit_tj_line(&mut out, line, y, first);
        first = false;
        y -= 14.0;
    }
    out.extend_from_slice(b"ET\n");
    out
}

fn emit_tj_line(out: &mut Vec<u8>, text: &str, y_pt: f64, first: bool) {
    if first {
        let mut hdr = String::with_capacity(32);
        let _ = writeln!(hdr, "50 {} Td", format_pdf_real(y_pt));
        out.extend_from_slice(hdr.as_bytes());
    } else {
        out.extend_from_slice(b"0 -14 Td\n");
    }
    out.push(b'(');
    write_escaped_pdf_string(out, text.as_bytes());
    out.extend_from_slice(b") Tj\n");
}

fn write_escaped_pdf_string(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x20..=0x7E => out.push(b),
            _ => {
                let mut oct = String::with_capacity(4);
                let _ = write!(oct, "\\{b:03o}");
                out.extend_from_slice(oct.as_bytes());
            }
        }
    }
}

fn write_page_object(out: &mut Vec<u8>, page_id: u32, content_id: u32, width: f64, height: f64) {
    let w = format_pdf_real(width);
    let h = format_pdf_real(height);
    let obj = format!(
        "{page_id} 0 obj\n\
         << /Type /Page /Parent {PAGES_ROOT_ID} 0 R /MediaBox [0 0 {w} {h}] \
         /Resources << /Font << /F1 {FONT_OBJ_ID} 0 R >> >> /Contents {content_id} 0 R >>\n\
         endobj\n"
    );
    out.extend_from_slice(obj.as_bytes());
}

fn write_stream_object(out: &mut Vec<u8>, obj_id: u32, stream: &[u8]) {
    let hdr = format!("{obj_id} 0 obj\n<< /Length {} >>\nstream\n", stream.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(stream);
    if !stream.ends_with(b"\n") {
        out.push(b'\n');
    }
    out.extend_from_slice(b"endstream\nendobj\n");
}

fn write_xref_and_trailer(
    out: &mut Vec<u8>,
    offsets: &BTreeMap<u32, usize>,
    max_id: u32,
    xref_offset: usize,
) -> Result<(), CreativeError> {
    let size = u64::from(max_id) + 1;
    let hdr = format!("xref\n0 {size}\n0000000000 65535 f \n");
    out.extend_from_slice(hdr.as_bytes());

    for id in 1..=max_id {
        let offset = offsets.get(&id).copied().ok_or_else(|| {
            CreativeError::InvalidPdf(format!("missing xref offset for object {id}"))
        })?;
        let line = format!("{offset:010} 00000 n \n");
        out.extend_from_slice(line.as_bytes());
    }

    let trailer = format!(
        "trailer\n<< /Size {size} /Root {CATALOG_ID} 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"
    );
    out.extend_from_slice(trailer.as_bytes());
    Ok(())
}

fn format_pdf_real(v: f64) -> String {
    if !v.is_finite() || v == 0.0 {
        return "0".to_string();
    }
    let formatted = format!("{v:.6}");
    formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

fn trim_ascii_end(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[..end]
}

fn count_xref_sections(bytes: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos < bytes.len() {
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map_or(bytes.len(), |rel| pos + rel);
        let line = trim_ascii_end(&bytes[pos..line_end]);
        if line == b"xref" {
            count += 1;
        }
        pos = advance_past_eol(bytes, line_end);
    }
    count
}

fn advance_past_eol(bytes: &[u8], pos: usize) -> usize {
    if pos >= bytes.len() {
        return bytes.len();
    }
    if bytes[pos] == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
        pos + 2
    } else {
        pos + 1
    }
}

fn find_valid_startxref(bytes: &[u8]) -> Result<usize, CreativeError> {
    let needle = b"startxref";
    let pos = bytes
        .windows(needle.len())
        .rposition(|w| w == needle)
        .ok_or_else(|| CreativeError::InvalidPdf("missing startxref keyword".to_string()))?;
    let (offset, _) = parse_usize_after(&bytes[pos + needle.len()..])
        .ok_or_else(|| CreativeError::InvalidPdf("invalid startxref offset".to_string()))?;
    if offset >= bytes.len() {
        return Err(CreativeError::InvalidPdf(
            "startxref offset out of bounds".to_string(),
        ));
    }
    let rest = skip_ascii_ws(bytes, offset);
    if !bytes.get(rest..).is_some_and(|s| s.starts_with(b"xref")) {
        return Err(CreativeError::InvalidPdf(
            "startxref does not point to an xref table".to_string(),
        ));
    }
    Ok(offset)
}

fn scan_indirect_objects(bytes: &[u8]) -> Result<BTreeMap<u32, RawIndirectObj>, CreativeError> {
    let mut objects = BTreeMap::new();
    let mut pos = 0usize;

    while pos < bytes.len() {
        if let Some((id, body_start)) = parse_obj_header_at(bytes, pos) {
            let (raw, next_pos) = read_indirect_object_body(bytes, body_start)?;
            objects.insert(id, raw);
            pos = next_pos;
        } else {
            let line_end = bytes[pos..]
                .iter()
                .position(|&b| b == b'\n' || b == b'\r')
                .map_or(bytes.len(), |rel| pos + rel);
            pos = advance_past_eol(bytes, line_end);
        }
    }
    Ok(objects)
}

fn parse_obj_header_at(bytes: &[u8], pos: usize) -> Option<(u32, usize)> {
    let mut cursor = skip_ascii_ws_horizontal(bytes, pos);
    let (id_usize, consumed_id) = parse_usize_at(&bytes[cursor..])?;
    let id = u32::try_from(id_usize).ok()?;
    cursor += consumed_id;

    let after_id = skip_ascii_ws(bytes, cursor);
    if after_id == cursor {
        return None;
    }
    let (_, consumed_gen) = parse_usize_at(&bytes[after_id..])?;
    cursor = after_id + consumed_gen;

    let after_gen = skip_ascii_ws(bytes, cursor);
    if after_gen == cursor {
        return None;
    }
    let tail = bytes.get(after_gen..)?;
    if !tail.starts_with(b"obj") {
        return None;
    }
    let next = after_gen + 3;
    if let Some(&b) = bytes.get(next)
        && !is_pdf_delimiter_or_ws(b)
    {
        return None;
    }
    Some((id, next))
}

fn read_indirect_object_body(
    bytes: &[u8],
    start: usize,
) -> Result<(RawIndirectObj, usize), CreativeError> {
    let Some(endobj_rel) = find_keyword_token(&bytes[start..], b"endobj") else {
        return Err(CreativeError::InvalidPdf(
            "unterminated indirect object (missing endobj)".to_string(),
        ));
    };
    let naive_end = start + endobj_rel;

    // Check whether this object contains a `stream ... endstream` section before `endobj`.
    if let Some(stream_rel) = find_keyword_token(&bytes[start..naive_end], b"stream") {
        let dict_bytes = bytes[start..start + stream_rel].to_vec();
        let data_start = skip_stream_header_eol(bytes, start + stream_rel + b"stream".len())?;
        let (stream_bytes, after_stream) = read_stream_bytes(bytes, data_start, &dict_bytes)?;
        let after_ws = skip_ascii_ws(bytes, after_stream);
        let end_rel = find_keyword_token(&bytes[after_ws..], b"endobj").ok_or_else(|| {
            CreativeError::InvalidPdf("missing endobj after endstream".to_string())
        })?;
        let next_pos = after_ws + end_rel + b"endobj".len();
        return Ok((
            RawIndirectObj {
                dict_bytes,
                stream: Some(stream_bytes),
            },
            next_pos,
        ));
    }

    Ok((
        RawIndirectObj {
            dict_bytes: bytes[start..naive_end].to_vec(),
            stream: None,
        },
        naive_end + b"endobj".len(),
    ))
}

fn skip_stream_header_eol(bytes: &[u8], pos: usize) -> Result<usize, CreativeError> {
    if bytes.get(pos) == Some(&b'\r') && bytes.get(pos + 1) == Some(&b'\n') {
        Ok(pos + 2)
    } else if bytes.get(pos) == Some(&b'\n') || bytes.get(pos) == Some(&b'\r') {
        Ok(pos + 1)
    } else {
        Err(CreativeError::InvalidPdf(
            "stream keyword must be followed by EOL".to_string(),
        ))
    }
}

fn read_stream_bytes(
    bytes: &[u8],
    data_start: usize,
    dict_bytes: &[u8],
) -> Result<(Vec<u8>, usize), CreativeError> {
    if let Some(length) = extract_dict_usize(dict_bytes, b"/Length") {
        let data_end = data_start
            .checked_add(length)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| {
                CreativeError::InvalidPdf("stream /Length exceeds PDF bounds".to_string())
            })?;
        let after_data = skip_ascii_ws(bytes, data_end);
        if bytes
            .get(after_data..)
            .is_some_and(|s| s.starts_with(b"endstream"))
        {
            return Ok((
                bytes[data_start..data_end].to_vec(),
                after_data + b"endstream".len(),
            ));
        }
    }

    let end_rel = find_keyword_token(&bytes[data_start..], b"endstream")
        .ok_or_else(|| CreativeError::InvalidPdf("unterminated stream".to_string()))?;
    let mut data_end = data_start + end_rel;
    if data_end > data_start && bytes[data_end - 1] == b'\n' {
        data_end -= 1;
        if data_end > data_start && bytes[data_end - 1] == b'\r' {
            data_end -= 1;
        }
    }
    Ok((
        bytes[data_start..data_end].to_vec(),
        data_start + end_rel + b"endstream".len(),
    ))
}

fn find_latest_trailer_root(bytes: &[u8]) -> Result<u32, CreativeError> {
    let mut root_id = None;
    let mut pos = 0usize;
    let needle = b"trailer";

    while let Some(rel) = find_keyword_token(&bytes[pos..], needle) {
        let after = skip_ascii_ws(bytes, pos + rel + needle.len());
        if bytes.get(after..).is_some_and(|s| s.starts_with(b"<<")) {
            let dict_end = find_matching_dict_end(bytes, after)?;
            if let Some(root) = extract_dict_ref(&bytes[after..dict_end], b"/Root") {
                root_id = Some(root);
            }
            pos = dict_end;
        } else {
            pos = after.max(pos + rel + needle.len());
        }
    }

    root_id.ok_or_else(|| CreativeError::InvalidPdf("missing /Root in trailer".to_string()))
}

fn find_matching_dict_end(bytes: &[u8], start: usize) -> Result<usize, CreativeError> {
    let mut depth = 0usize;
    let mut i = start;
    while i + 1 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'<' {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'>' && bytes[i + 1] == b'>' {
            depth = depth.saturating_sub(1);
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else if bytes[i] == b'(' {
            i = skip_literal_string(bytes, i)?;
        } else {
            i += 1;
        }
    }
    Err(CreativeError::InvalidPdf(
        "unterminated dictionary".to_string(),
    ))
}

fn collect_pages(
    objects: &BTreeMap<u32, RawIndirectObj>,
    node_id: u32,
    inherited_media_box: Option<[f64; 4]>,
    depth: usize,
    visited: &mut BTreeSet<u32>,
    out_pages: &mut Vec<PdfPageParsed>,
) -> Result<(), CreativeError> {
    if depth > MAX_PAGES_TREE_DEPTH {
        return Err(CreativeError::InvalidPdf(
            "/Pages tree exceeds maximum depth".to_string(),
        ));
    }
    if !visited.insert(node_id) {
        return Err(CreativeError::InvalidPdf(format!(
            "cyclic /Kids reference at object {node_id}"
        )));
    }

    let node = objects
        .get(&node_id)
        .ok_or_else(|| CreativeError::InvalidPdf(format!("missing page tree object {node_id}")))?;
    let node_type = extract_dict_name(&node.dict_bytes, b"/Type")
        .ok_or_else(|| CreativeError::InvalidPdf(format!("object {node_id} missing /Type")))?;
    let media_box = match parse_media_box(&node.dict_bytes)? {
        Some(mb) => Some(mb),
        None => inherited_media_box,
    };

    if node_type == b"Pages" {
        let kids = parse_kids_refs(&node.dict_bytes)?;
        for kid_id in kids {
            collect_pages(objects, kid_id, media_box, depth + 1, visited, out_pages)?;
        }
        Ok(())
    } else if node_type == b"Page" {
        if out_pages.len() >= MAX_PDF_PAGES {
            return Err(CreativeError::InvalidPdf(format!(
                "page count exceeds MAX_PDF_PAGES ({MAX_PDF_PAGES})"
            )));
        }
        let mb = media_box.ok_or_else(|| {
            CreativeError::InvalidPdf(format!("page object {node_id} missing /MediaBox"))
        })?;
        let content_stream = collect_page_contents(objects, &node.dict_bytes, node_id)?;
        let extracted_text = extract_tj_strings(&content_stream)?;
        let page_number = u32::try_from(out_pages.len() + 1)
            .map_err(|_| CreativeError::InvalidPdf("page number overflow".to_string()))?;
        out_pages.push(PdfPageParsed {
            page_number,
            object_id: node_id,
            media_box: mb,
            content_stream,
            extracted_text,
        });
        Ok(())
    } else {
        Err(CreativeError::InvalidPdf(format!(
            "unexpected /Type in page tree object {node_id}"
        )))
    }
}

fn collect_page_contents(
    objects: &BTreeMap<u32, RawIndirectObj>,
    dict_bytes: &[u8],
    page_id: u32,
) -> Result<Vec<u8>, CreativeError> {
    let Some(val_start) = find_dict_value_start(dict_bytes, b"/Contents") else {
        return Ok(Vec::new());
    };
    let refs = if dict_bytes.get(val_start) == Some(&b'[') {
        parse_ref_array(&dict_bytes[val_start..])?
    } else if let Some(single) = parse_indirect_ref_at(&dict_bytes[val_start..]) {
        vec![single]
    } else {
        return Err(CreativeError::InvalidPdf(format!(
            "malformed /Contents on page object {page_id}"
        )));
    };

    let mut out = Vec::new();
    for (i, ref_id) in refs.into_iter().enumerate() {
        let obj = objects.get(&ref_id).ok_or_else(|| {
            CreativeError::InvalidPdf(format!("missing /Contents object {ref_id}"))
        })?;
        let stream = obj.stream.as_ref().ok_or_else(|| {
            CreativeError::InvalidPdf(format!("/Contents object {ref_id} has no stream"))
        })?;
        if i > 0 && !out.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.extend_from_slice(stream);
    }
    Ok(out)
}

fn parse_kids_refs(dict_bytes: &[u8]) -> Result<Vec<u32>, CreativeError> {
    let val_start = find_dict_value_start(dict_bytes, b"/Kids")
        .ok_or_else(|| CreativeError::InvalidPdf("/Pages missing /Kids array".to_string()))?;
    if dict_bytes.get(val_start) != Some(&b'[') {
        return Err(CreativeError::InvalidPdf(
            "/Kids value must be an array".to_string(),
        ));
    }
    parse_ref_array(&dict_bytes[val_start..])
}

fn parse_ref_array(slice: &[u8]) -> Result<Vec<u32>, CreativeError> {
    let close = slice
        .iter()
        .position(|&b| b == b']')
        .ok_or_else(|| CreativeError::InvalidPdf("unterminated array".to_string()))?;
    let mut refs = Vec::new();
    let mut pos = 1usize;
    while pos < close {
        pos = skip_ascii_ws(slice, pos);
        if pos >= close {
            break;
        }
        let (id, consumed) = parse_indirect_ref_with_len(&slice[pos..close]).ok_or_else(|| {
            CreativeError::InvalidPdf("malformed indirect ref in array".to_string())
        })?;
        refs.push(id);
        pos += consumed;
    }
    Ok(refs)
}

fn parse_media_box(dict_bytes: &[u8]) -> Result<Option<[f64; 4]>, CreativeError> {
    let Some(val_start) = find_dict_value_start(dict_bytes, b"/MediaBox") else {
        return Ok(None);
    };
    let slice = &dict_bytes[val_start..];
    if !slice.starts_with(b"[") {
        return Err(CreativeError::InvalidPdf(
            "/MediaBox must be an array".to_string(),
        ));
    }
    let close = slice
        .iter()
        .position(|&b| b == b']')
        .ok_or_else(|| CreativeError::InvalidPdf("unterminated /MediaBox array".to_string()))?;
    let inner = std::str::from_utf8(&slice[1..close])
        .map_err(|_| CreativeError::InvalidPdf("/MediaBox contains invalid UTF-8".to_string()))?;
    let tokens: Vec<&str> = inner.split_ascii_whitespace().collect();
    if tokens.len() != 4 {
        return Err(CreativeError::InvalidPdf(format!(
            "/MediaBox must have exactly 4 numbers, found {}",
            tokens.len()
        )));
    }
    let mut values = [0.0f64; 4];
    for (i, tok) in tokens.iter().enumerate() {
        let v = tok
            .parse::<f64>()
            .map_err(|_| CreativeError::InvalidPdf(format!("invalid /MediaBox number: {tok}")))?;
        if !v.is_finite() {
            return Err(CreativeError::InvalidPdf(
                "/MediaBox contains non-finite number".to_string(),
            ));
        }
        values[i] = v;
    }
    Ok(Some(values))
}

fn extract_tj_strings(stream: &[u8]) -> Result<Vec<String>, CreativeError> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < stream.len() {
        match stream[i] {
            b'%' => {
                while i < stream.len() && stream[i] != b'\n' && stream[i] != b'\r' {
                    i += 1;
                }
            }
            b'(' => {
                let (decoded, next) = parse_and_unescape_pdf_string(stream, i)?;
                let after_ws = skip_ascii_ws(stream, next);
                if is_tj_operator(&stream[after_ws..]) {
                    let text = String::from_utf8(decoded).map_err(|_| {
                        CreativeError::InvalidPdf("PDF text string is not valid UTF-8".to_string())
                    })?;
                    out.push(text);
                    i = after_ws + 2;
                } else {
                    i = next;
                }
            }
            _ => i += 1,
        }
    }
    Ok(out)
}

fn is_tj_operator(slice: &[u8]) -> bool {
    if !slice.starts_with(b"Tj") {
        return false;
    }
    match slice.get(2) {
        None => true,
        Some(&b) => is_pdf_delimiter_or_ws(b),
    }
}

fn skip_literal_string(bytes: &[u8], start: usize) -> Result<usize, CreativeError> {
    let (_, next) = parse_and_unescape_pdf_string(bytes, start)?;
    Ok(next)
}

fn parse_and_unescape_pdf_string(
    bytes: &[u8],
    start: usize,
) -> Result<(Vec<u8>, usize), CreativeError> {
    let mut out = Vec::new();
    let mut i = start + 1;
    let mut depth = 1usize;

    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return Err(CreativeError::InvalidPdf(
                        "unterminated escape in PDF string".to_string(),
                    ));
                }
                i = decode_string_escape(bytes, i, &mut out);
            }
            b'(' => {
                depth += 1;
                out.push(b'(');
                i += 1;
            }
            b')' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok((out, i));
                }
                out.push(b')');
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Err(CreativeError::InvalidPdf(
        "unterminated literal string in PDF".to_string(),
    ))
}

fn decode_string_escape(bytes: &[u8], pos: usize, out: &mut Vec<u8>) -> usize {
    match bytes[pos] {
        b'n' => out.push(b'\n'),
        b'r' => out.push(b'\r'),
        b't' => out.push(b'\t'),
        b'b' => out.push(0x08),
        b'f' => out.push(0x0C),
        b'(' => out.push(b'('),
        b')' => out.push(b')'),
        b'\\' => out.push(b'\\'),
        b'\n' => {}
        b'\r' => {
            if bytes.get(pos + 1) == Some(&b'\n') {
                return pos + 2;
            }
        }
        b'0'..=b'7' => {
            let mut val = u16::from(bytes[pos] - b'0');
            let mut len = 1usize;
            while len < 3 {
                if let Some(&d) = bytes.get(pos + len)
                    && (b'0'..=b'7').contains(&d)
                {
                    val = val * 8 + u16::from(d - b'0');
                    len += 1;
                } else {
                    break;
                }
            }
            out.push((val & 0xFF) as u8);
            return pos + len;
        }
        other => out.push(other),
    }
    pos + 1
}

fn find_dict_value_start(dict_bytes: &[u8], key: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + key.len() <= dict_bytes.len() {
        if dict_bytes[i] == b'(' {
            i = skip_literal_string(dict_bytes, i).ok()?;
            continue;
        }
        if dict_bytes[i..].starts_with(key) {
            let next = i + key.len();
            if dict_bytes
                .get(next)
                .is_none_or(|&b| is_pdf_delimiter_or_ws(b))
            {
                return Some(skip_ascii_ws(dict_bytes, next));
            }
        }
        i += 1;
    }
    None
}

fn extract_dict_name<'a>(dict_bytes: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let val_start = find_dict_value_start(dict_bytes, key)?;
    if dict_bytes.get(val_start) != Some(&b'/') {
        return None;
    }
    let name_start = val_start + 1;
    let len = dict_bytes[name_start..]
        .iter()
        .take_while(|&&b| !is_pdf_delimiter_or_ws(b))
        .count();
    if len == 0 {
        None
    } else {
        Some(&dict_bytes[name_start..name_start + len])
    }
}

fn extract_dict_ref(dict_bytes: &[u8], key: &[u8]) -> Option<u32> {
    let val_start = find_dict_value_start(dict_bytes, key)?;
    parse_indirect_ref_at(&dict_bytes[val_start..])
}

fn extract_dict_usize(dict_bytes: &[u8], key: &[u8]) -> Option<usize> {
    let val_start = find_dict_value_start(dict_bytes, key)?;
    let (v, consumed) = parse_usize_at(&dict_bytes[val_start..])?;
    // Ensure `/Length 12 0 R` (indirect ref) is not mistaken for direct integer `/Length 12`.
    let after = skip_ascii_ws(dict_bytes, val_start + consumed);
    if let Some((_gen, gen_len)) = parse_usize_at(&dict_bytes[after..]) {
        let after_gen = skip_ascii_ws(dict_bytes, after + gen_len);
        if dict_bytes.get(after_gen) == Some(&b'R') {
            return None;
        }
    }
    Some(v)
}

fn parse_indirect_ref_at(slice: &[u8]) -> Option<u32> {
    parse_indirect_ref_with_len(slice).map(|(id, _)| id)
}

fn parse_indirect_ref_with_len(slice: &[u8]) -> Option<(u32, usize)> {
    let (id_usize, c1) = parse_usize_at(slice)?;
    let id = u32::try_from(id_usize).ok()?;
    let after_id = skip_ascii_ws(slice, c1);
    if after_id == c1 {
        return None;
    }
    let (_, c2) = parse_usize_at(&slice[after_id..])?;
    let after_gen = skip_ascii_ws(slice, after_id + c2);
    if after_gen == after_id + c2 || slice.get(after_gen) != Some(&b'R') {
        return None;
    }
    let end = after_gen + 1;
    if let Some(&b) = slice.get(end)
        && !is_pdf_delimiter_or_ws(b)
    {
        return None;
    }
    Some((id, end))
}

fn find_keyword_token(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() {
        let rel = haystack[pos..]
            .windows(needle.len())
            .position(|w| w == needle)?;
        let idx = pos + rel;
        let left_ok = idx == 0 || is_pdf_delimiter_or_ws(haystack[idx - 1]);
        let right_ok = haystack
            .get(idx + needle.len())
            .is_none_or(|&b| is_pdf_delimiter_or_ws(b));
        if left_ok && right_ok {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

fn parse_usize_after(slice: &[u8]) -> Option<(usize, usize)> {
    let start = skip_ascii_ws(slice, 0);
    let (val, len) = parse_usize_at(&slice[start..])?;
    Some((val, start + len))
}

fn parse_usize_at(slice: &[u8]) -> Option<(usize, usize)> {
    let len = slice.iter().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return None;
    }
    let val = std::str::from_utf8(&slice[..len])
        .ok()?
        .parse::<usize>()
        .ok()?;
    Some((val, len))
}

fn skip_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

fn skip_ascii_ws_horizontal(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
        pos += 1;
    }
    pos
}

fn is_pdf_delimiter_or_ws(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
        )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::pdf_cos::{CosObj, append_incremental_update};

    fn make_page(width: f64, height: f64, title: &str, lines: &[&str]) -> PdfPageSpec {
        PdfPageSpec {
            width_pt: width,
            height_pt: height,
            title: title.to_string(),
            text_lines: lines.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn roundtrip_single_page_with_special_chars() -> Result<(), CreativeError> {
        let pages = vec![make_page(
            612.0,
            792.0,
            "Cover (Draft) \\ v1",
            &["Line 1: (parens) & \\backslash\\", "Line 2: plain ASCII"],
        )];
        let pdf = build_multipage_pdf_cos(&pages)?;
        assert!(pdf.starts_with(b"%PDF-1.7\n"));
        assert!(pdf.ends_with(b"%%EOF\n"));

        let parsed = parse_multipage_pdf_cos(&pdf)?;
        assert_eq!(parsed.page_count, 1);
        assert_eq!(parsed.catalog_id, 1);
        assert_eq!(parsed.pages_root_id, 2);
        assert_eq!(parsed.xref_count, 1);
        assert!(parsed.startxref < pdf.len());

        let p = &parsed.pages[0];
        assert_eq!(p.page_number, 1);
        assert_eq!(p.object_id, 4);
        assert_eq!(p.media_box, [0.0, 0.0, 612.0, 792.0]);
        assert_eq!(
            p.extracted_text,
            vec![
                "Cover (Draft) \\ v1".to_string(),
                "Line 1: (parens) & \\backslash\\".to_string(),
                "Line 2: plain ASCII".to_string(),
            ]
        );
        Ok(())
    }

    #[test]
    fn roundtrip_three_and_twelve_pages() -> Result<(), CreativeError> {
        for count in [3usize, 12usize] {
            let specs: Vec<PdfPageSpec> = (1..=count)
                .map(|n| {
                    let w = 595.0 + (n as f64);
                    let h = 842.0;
                    make_page(
                        w,
                        h,
                        &format!("Page {n} (Title)"),
                        &[
                            &format!("Body A on {n} \\ end"),
                            &format!("Body B on {n} (ok)"),
                        ],
                    )
                })
                .collect();

            let pdf = build_multipage_pdf_cos(&specs)?;
            let parsed = parse_multipage_pdf_cos(&pdf)?;
            assert_eq!(parsed.page_count, count);
            assert_eq!(parsed.xref_count, 1);

            for (idx, (spec, parsed_page)) in specs.iter().zip(parsed.pages.iter()).enumerate() {
                assert_eq!(parsed_page.page_number as usize, idx + 1);
                assert_eq!(
                    parsed_page.media_box,
                    [0.0, 0.0, spec.width_pt, spec.height_pt]
                );
                assert_eq!(parsed_page.extracted_text.len(), 3);
                assert_eq!(parsed_page.extracted_text[0], spec.title);
                assert_eq!(parsed_page.extracted_text[1], spec.text_lines[0]);
                assert_eq!(parsed_page.extracted_text[2], spec.text_lines[1]);
            }
        }
        Ok(())
    }

    #[test]
    fn incremental_update_preserves_prefix_and_overrides_object() -> Result<(), CreativeError> {
        let specs = vec![
            make_page(612.0, 792.0, "P1", &["Original line"]),
            make_page(612.0, 792.0, "P2", &["Second page"]),
        ];
        let base = build_multipage_pdf_cos(&specs)?;

        let mut updated_page = BTreeMap::new();
        updated_page.insert("Type".to_string(), CosObj::Name("Page".to_string()));
        updated_page.insert("Parent".to_string(), CosObj::Ref(2, 0));
        updated_page.insert(
            "MediaBox".to_string(),
            CosObj::Array(vec![
                CosObj::Int(0),
                CosObj::Int(0),
                CosObj::Int(500),
                CosObj::Int(700),
            ]),
        );
        updated_page.insert("Contents".to_string(), CosObj::Ref(5, 0));

        let updated = append_incremental_update(
            &base,
            &[
                (4, 0, CosObj::Dict(updated_page)),
                (99, 0, CosObj::Str(b"Signed note".to_vec())),
            ],
        );
        assert!(updated.starts_with(&base));

        let parsed = parse_multipage_pdf_cos(&updated)?;
        assert_eq!(parsed.page_count, 2);
        assert!(parsed.xref_count >= 2);
        assert_eq!(parsed.pages[0].media_box, [0.0, 0.0, 500.0, 700.0]);
        assert_eq!(
            parsed.pages[0].extracted_text,
            vec!["P1".to_string(), "Original line".to_string()]
        );
        assert_eq!(parsed.pages[1].media_box, [0.0, 0.0, 612.0, 792.0]);
        Ok(())
    }

    #[test]
    fn hostile_builder_inputs_fail_closed() {
        assert!(build_multipage_pdf_cos(&[]).is_err());

        let too_many: Vec<PdfPageSpec> = (0..=MAX_PDF_PAGES)
            .map(|_| make_page(612.0, 792.0, "", &[]))
            .collect();
        assert!(build_multipage_pdf_cos(&too_many).is_err());

        let neg_dim = [make_page(-1.0, 792.0, "bad", &[])];
        assert!(build_multipage_pdf_cos(&neg_dim).is_err());

        let nan_dim = [make_page(f64::NAN, 792.0, "bad", &[])];
        assert!(build_multipage_pdf_cos(&nan_dim).is_err());

        let inf_dim = [make_page(612.0, f64::INFINITY, "bad", &[])];
        assert!(build_multipage_pdf_cos(&inf_dim).is_err());

        let zero_dim = [make_page(0.0, 792.0, "bad", &[])];
        assert!(build_multipage_pdf_cos(&zero_dim).is_err());

        let too_many_lines = [PdfPageSpec {
            width_pt: 612.0,
            height_pt: 792.0,
            title: String::new(),
            text_lines: vec!["x".to_string(); MAX_PDF_LINES_PER_PAGE + 1],
        }];
        assert!(build_multipage_pdf_cos(&too_many_lines).is_err());
    }

    #[test]
    fn hostile_parser_inputs_fail_closed() -> Result<(), CreativeError> {
        let valid = build_multipage_pdf_cos(&[make_page(612.0, 792.0, "ok", &["hello"])])?;

        // Missing header.
        assert!(parse_multipage_pdf_cos(&valid[5..]).is_err());

        // Missing %%EOF.
        assert!(parse_multipage_pdf_cos(&valid[..valid.len() - 6]).is_err());

        // Malformed /MediaBox.
        let valid_str = String::from_utf8_lossy(&valid);
        let bad_mb = valid_str.replace("[0 0 612 792]", "[0 0 612]");
        assert!(parse_multipage_pdf_cos(bad_mb.as_bytes()).is_err());

        // Cyclic /Kids reference (pages root references itself).
        let cyclic = valid_str.replace("/Kids [4 0 R]", "/Kids [2 0 R]");
        assert!(parse_multipage_pdf_cos(cyclic.as_bytes()).is_err());

        Ok(())
    }
}

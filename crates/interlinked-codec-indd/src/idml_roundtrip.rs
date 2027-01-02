//! Fail-closed IDML XML/package parser and deterministic round-trip verifier.

use std::collections::BTreeMap;

use crate::InddError;
use crate::container::InddDocument;
use crate::header::InddEndian;
use crate::idml_xml::{IDML_CLEAN_MIMETYPE, emit_idml_package_manifest};

/// Maximum number of `<idPkg:Story>` entries allowed in a single IDML package.
pub const MAX_IDML_STORIES: usize = 256;

/// Maximum number of `<Content>` paragraphs allowed in a single IDML story XML file.
pub const MAX_IDML_PARAGRAPHS_PER_STORY: usize = 2_048;

/// Maximum byte size allowed for any single IDML package entry.
pub const MAX_IDML_ENTRY_BYTES: usize = 1024 * 1024;

/// Parsed IDML story entry from a `Stories/Story_*.xml` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIdmlStory {
    pub id: String,
    pub archive_path: String,
    pub paragraphs: Vec<String>,
}

/// Parsed metadata and ordered story references from `designmap.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIdmlDesignmap {
    pub active_master_index: u8,
    pub sequence_number: u64,
    pub file_pages: u32,
    pub endian: InddEndian,
    pub object_stream_endian: InddEndian,
    pub object_count: usize,
    pub story_srcs: Vec<String>,
}

/// Parsed clean-room IDML package archive manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIdmlPackage {
    pub mimetype: String,
    pub rootfile_path: String,
    pub designmap: ParsedIdmlDesignmap,
    pub stories: Vec<ParsedIdmlStory>,
}

/// Decodes the five XML 1.0 predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`).
///
/// Fails closed on any unknown or unterminated `&...` entity reference.
pub fn unescape_xml(input: &str) -> Result<String, InddError> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let semi_idx = after_amp
            .find(';')
            .ok_or_else(|| InddError::InvalidIdml("unterminated XML entity".to_string()))?;
        let entity = &after_amp[..semi_idx];
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            other => {
                return Err(InddError::InvalidIdml(format!(
                    "unknown XML entity: &{other};"
                )));
            }
        };
        out.push(decoded);
        rest = &after_amp[semi_idx + 1..];
    }

    out.push_str(rest);
    Ok(out)
}

/// Parses an IDML `designmap.xml` document and validates story archive paths.
pub fn parse_idml_designmap(xml: &str) -> Result<ParsedIdmlDesignmap, InddError> {
    check_entry_size("designmap.xml", xml)?;

    let (doc_tag, body) = extract_element_parts(xml, "<Document", "</Document>")?;
    let active_master_index = parse_attr_u8(doc_tag, "ActiveMasterIndex")?;
    if active_master_index > 1 {
        return Err(InddError::InvalidIdml(format!(
            "ActiveMasterIndex must be 0 or 1, got {active_master_index}"
        )));
    }
    let sequence_number = parse_attr_u64(doc_tag, "SequenceNumber")?;
    let file_pages = parse_attr_u32(doc_tag, "FilePages")?;
    let endian = parse_endian_attr(doc_tag, "Endian")?;
    let object_stream_endian = parse_endian_attr(doc_tag, "ObjectStreamEndian")?;
    let object_count = parse_attr_usize(doc_tag, "ObjectCount")?;
    let story_srcs = parse_story_refs(body)?;

    Ok(ParsedIdmlDesignmap {
        active_master_index,
        sequence_number,
        file_pages,
        endian,
        object_stream_endian,
        object_count,
        story_srcs,
    })
}

/// Parses an IDML story XML file, returning `(story_id, paragraphs)`.
pub fn parse_idml_story_xml(xml: &str) -> Result<(String, Vec<String>), InddError> {
    check_entry_size("story XML", xml)?;

    let (_, pkg_body) = extract_element_parts(xml, "<idPkg:Story", "</idPkg:Story>")?;
    let (story_tag, story_body) = extract_element_parts(pkg_body, "<Story", "</Story>")?;
    let story_id = extract_xml_attr(story_tag, "Self")?;
    let paragraphs = extract_content_paragraphs(story_body)?;

    Ok((story_id, paragraphs))
}

/// Parses and validates an entire in-memory IDML package manifest.
pub fn parse_idml_package_manifest(
    manifest: &BTreeMap<String, String>,
) -> Result<ParsedIdmlPackage, InddError> {
    for (path, body) in manifest {
        validate_archive_path(path)?;
        check_entry_size(path, body)?;
    }

    let mimetype = manifest
        .get("mimetype")
        .ok_or_else(|| InddError::InvalidIdml("missing mimetype entry".to_string()))?;
    if mimetype != IDML_CLEAN_MIMETYPE {
        return Err(InddError::InvalidIdml(format!(
            "unexpected mimetype: {mimetype}"
        )));
    }

    let container_xml = manifest
        .get("META-INF/container.xml")
        .ok_or_else(|| InddError::InvalidIdml("missing META-INF/container.xml".to_string()))?;
    let rootfile_path = parse_container_rootfile(container_xml)?;

    let designmap_xml = manifest.get(&rootfile_path).ok_or_else(|| {
        InddError::InvalidIdml(format!("missing rootfile entry: {rootfile_path}"))
    })?;
    let designmap = parse_idml_designmap(designmap_xml)?;

    let mut stories = Vec::with_capacity(designmap.story_srcs.len());
    for src in &designmap.story_srcs {
        let story_xml = manifest
            .get(src)
            .ok_or_else(|| InddError::InvalidIdml(format!("missing story entry: {src}")))?;
        let (id, paragraphs) = parse_idml_story_xml(story_xml)?;
        stories.push(ParsedIdmlStory {
            id,
            archive_path: src.clone(),
            paragraphs,
        });
    }

    Ok(ParsedIdmlPackage {
        mimetype: mimetype.clone(),
        rootfile_path,
        designmap,
        stories,
    })
}

/// Emits an IDML package manifest, parses it back, re-emits it canonically, and verifies
/// both structural equality and byte-for-byte manifest parity.
#[allow(clippy::type_complexity)]
pub fn roundtrip_idml_package(
    doc: &InddDocument,
    stories: &[(&str, &[&str])],
) -> Result<
    (
        BTreeMap<String, String>,
        ParsedIdmlPackage,
        BTreeMap<String, String>,
    ),
    InddError,
> {
    let emitted = emit_idml_package_manifest(doc, stories);
    let parsed = parse_idml_package_manifest(&emitted)?;
    verify_designmap_matches_doc(&parsed.designmap, doc)?;

    if parsed.stories.len() != stories.len() {
        return Err(InddError::InvalidIdml(format!(
            "story count mismatch after round-trip: expected {}, got {}",
            stories.len(),
            parsed.stories.len()
        )));
    }

    let para_slices: Vec<Vec<&str>> = parsed
        .stories
        .iter()
        .map(|story| story.paragraphs.iter().map(String::as_str).collect())
        .collect();
    let re_stories: Vec<(&str, &[&str])> = parsed
        .stories
        .iter()
        .zip(para_slices.iter())
        .map(|(story, paras)| (story.id.as_str(), paras.as_slice()))
        .collect();

    let re_emitted = emit_idml_package_manifest(doc, &re_stories);
    if re_emitted != emitted {
        return Err(InddError::InvalidIdml(
            "re-emitted IDML manifest does not match original byte-for-byte".to_string(),
        ));
    }

    Ok((emitted, parsed, re_emitted))
}

fn verify_designmap_matches_doc(
    designmap: &ParsedIdmlDesignmap,
    doc: &InddDocument,
) -> Result<(), InddError> {
    let matches = usize::from(designmap.active_master_index) == doc.active_master_index
        && designmap.sequence_number == doc.master.sequence_number
        && designmap.file_pages == doc.master.file_pages
        && designmap.endian == doc.master.endian
        && designmap.object_stream_endian == doc.master.object_stream_endian
        && designmap.object_count == doc.objects.len();
    if !matches {
        return Err(InddError::InvalidIdml(
            "parsed designmap metadata does not match InddDocument".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn check_entry_size(label: &str, content: &str) -> Result<(), InddError> {
    if content.len() > MAX_IDML_ENTRY_BYTES {
        return Err(InddError::InvalidIdml(format!(
            "entry {label} exceeds MAX_IDML_ENTRY_BYTES ({MAX_IDML_ENTRY_BYTES})"
        )));
    }
    Ok(())
}

pub(crate) fn validate_archive_path(path: &str) -> Result<(), InddError> {
    if path.is_empty() {
        return Err(InddError::InvalidIdml("empty archive path".to_string()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(InddError::InvalidIdml(format!(
            "absolute archive path rejected: {path}"
        )));
    }
    if path.contains('\\') || path.contains(':') || path.chars().any(char::is_control) {
        return Err(InddError::InvalidIdml(format!(
            "invalid character in archive path: {path}"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == ".." || segment == "." {
            return Err(InddError::InvalidIdml(format!(
                "path traversal or empty segment rejected: {path}"
            )));
        }
    }
    Ok(())
}

fn parse_container_rootfile(xml: &str) -> Result<String, InddError> {
    let (_, body) = extract_element_parts(xml, "<container", "</container>")?;
    let (_, rootfiles_body) = extract_element_parts(body, "<rootfiles", "</rootfiles>")?;
    let tag_start = rootfiles_body
        .find("<rootfile")
        .ok_or_else(|| InddError::InvalidIdml("missing <rootfile> in container.xml".to_string()))?;
    let tag_end = find_tag_end(rootfiles_body, tag_start)?;
    let tag = &rootfiles_body[tag_start..tag_end];
    let path = extract_xml_attr(tag, "full-path")?;
    validate_archive_path(&path)?;
    if let Ok(media_type) = extract_xml_attr(tag, "media-type")
        && media_type != IDML_CLEAN_MIMETYPE
    {
        return Err(InddError::InvalidIdml(format!(
            "unexpected container rootfile media-type: {media_type}"
        )));
    }
    Ok(path)
}

fn parse_story_refs(body: &str) -> Result<Vec<String>, InddError> {
    let mut srcs = Vec::new();
    let mut rest = body;
    let needle = "<idPkg:Story";

    while let Some(idx) = rest.find(needle) {
        let after_name = &rest[idx + needle.len()..];
        if !after_name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_whitespace() || ch == '/' || ch == '>')
        {
            return Err(InddError::InvalidIdml(
                "malformed <idPkg:Story> tag in designmap.xml".to_string(),
            ));
        }
        let tag_end = find_tag_end(rest, idx)?;
        let tag = &rest[idx..tag_end];
        let src = extract_xml_attr(tag, "src")?;
        validate_archive_path(&src)?;
        if srcs.len() >= MAX_IDML_STORIES {
            return Err(InddError::InvalidIdml(format!(
                "story count exceeds MAX_IDML_STORIES ({MAX_IDML_STORIES})"
            )));
        }
        srcs.push(src);
        rest = &rest[tag_end..];
    }

    Ok(srcs)
}

fn extract_content_paragraphs(story_body: &str) -> Result<Vec<String>, InddError> {
    let mut paragraphs = Vec::new();
    let mut rest = story_body;
    let open_tag = "<Content>";
    let close_tag = "</Content>";

    loop {
        let next_open = rest.find(open_tag);
        let next_close = rest.find(close_tag);

        match (next_open, next_close) {
            (None, None) => break,
            (None, Some(_)) => {
                return Err(InddError::InvalidIdml(
                    "orphan </Content> closing tag".to_string(),
                ));
            }
            (Some(open_idx), Some(close_idx)) if close_idx < open_idx => {
                return Err(InddError::InvalidIdml(
                    "</Content> appeared before <Content>".to_string(),
                ));
            }
            (Some(_), None) => {
                return Err(InddError::InvalidIdml("unclosed <Content> tag".to_string()));
            }
            (Some(open_idx), Some(_)) => {
                let inner_start = open_idx + open_tag.len();
                let after_open = &rest[inner_start..];
                let rel_close = after_open
                    .find(close_tag)
                    .ok_or_else(|| InddError::InvalidIdml("unclosed <Content> tag".to_string()))?;
                if paragraphs.len() >= MAX_IDML_PARAGRAPHS_PER_STORY {
                    return Err(InddError::InvalidIdml(format!(
                        "paragraph count exceeds MAX_IDML_PARAGRAPHS_PER_STORY ({MAX_IDML_PARAGRAPHS_PER_STORY})"
                    )));
                }
                let raw = &after_open[..rel_close];
                if raw.contains(open_tag) {
                    return Err(InddError::InvalidIdml(
                        "nested <Content> tag rejected".to_string(),
                    ));
                }
                paragraphs.push(unescape_xml(raw)?);
                rest = &after_open[rel_close + close_tag.len()..];
            }
        }
    }

    Ok(paragraphs)
}

pub(crate) fn extract_element_parts<'a>(
    xml: &'a str,
    open_prefix: &str,
    close_tag: &str,
) -> Result<(&'a str, &'a str), InddError> {
    let start = xml
        .find(open_prefix)
        .ok_or_else(|| InddError::InvalidIdml(format!("missing opening tag {open_prefix}")))?;
    let after_prefix = &xml[start + open_prefix.len()..];
    if !after_prefix
        .chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_whitespace() || ch == '>')
    {
        return Err(InddError::InvalidIdml(format!(
            "malformed opening tag {open_prefix}"
        )));
    }
    let tag_end = find_tag_end(xml, start)?;
    let open_tag = &xml[start..tag_end];
    if open_tag.ends_with("/>") {
        return Err(InddError::InvalidIdml(format!(
            "unexpected self-closing tag {open_prefix}"
        )));
    }
    let rel_close = xml[tag_end..]
        .find(close_tag)
        .ok_or_else(|| InddError::InvalidIdml(format!("missing closing tag {close_tag}")))?;
    let body = &xml[tag_end..tag_end + rel_close];
    Ok((open_tag, body))
}

pub(crate) fn find_tag_end(xml: &str, start: usize) -> Result<usize, InddError> {
    let mut in_quote = false;
    for (offset, ch) in xml[start..].char_indices() {
        match ch {
            '"' => in_quote = !in_quote,
            '>' if !in_quote => return Ok(start + offset + 1),
            _ => {}
        }
    }
    Err(InddError::InvalidIdml("unterminated XML tag".to_string()))
}

pub(crate) fn extract_xml_attr(tag: &str, name: &str) -> Result<String, InddError> {
    let mut pos = 0usize;
    let bytes = tag.as_bytes();
    while pos < bytes.len() {
        let Some(rel) = tag[pos..].find(name) else {
            break;
        };
        let idx = pos + rel;
        let left_ws = idx > 0 && bytes[idx - 1].is_ascii_whitespace();
        let after = idx + name.len();
        if left_ws && let Some(val_start) = skip_attr_equals_quote(&tag[after..]) {
            let content_start = after + val_start;
            let quote_end = tag[content_start..]
                .find('"')
                .ok_or_else(|| InddError::InvalidIdml(format!("unterminated attribute {name}")))?;
            return unescape_xml(&tag[content_start..content_start + quote_end]);
        }
        pos = after;
    }
    Err(InddError::InvalidIdml(format!(
        "missing XML attribute {name}"
    )))
}

fn skip_attr_equals_quote(rest: &str) -> Option<usize> {
    let mut idx = 0usize;
    let bytes = rest.as_bytes();
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'=') {
        return None;
    }
    idx += 1;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    Some(idx + 1)
}

fn parse_attr_u8(tag: &str, name: &str) -> Result<u8, InddError> {
    let raw = extract_xml_attr(tag, name)?;
    raw.parse::<u8>()
        .map_err(|_| InddError::InvalidIdml(format!("invalid u8 for {name}: {raw}")))
}

fn parse_attr_u32(tag: &str, name: &str) -> Result<u32, InddError> {
    let raw = extract_xml_attr(tag, name)?;
    raw.parse::<u32>()
        .map_err(|_| InddError::InvalidIdml(format!("invalid u32 for {name}: {raw}")))
}

fn parse_attr_u64(tag: &str, name: &str) -> Result<u64, InddError> {
    let raw = extract_xml_attr(tag, name)?;
    raw.parse::<u64>()
        .map_err(|_| InddError::InvalidIdml(format!("invalid u64 for {name}: {raw}")))
}

fn parse_attr_usize(tag: &str, name: &str) -> Result<usize, InddError> {
    let raw = extract_xml_attr(tag, name)?;
    raw.parse::<usize>()
        .map_err(|_| InddError::InvalidIdml(format!("invalid usize for {name}: {raw}")))
}

fn parse_endian_attr(tag: &str, name: &str) -> Result<InddEndian, InddError> {
    let raw = extract_xml_attr(tag, name)?;
    match raw.as_str() {
        "little" => Ok(InddEndian::Little),
        "big" => Ok(InddEndian::Big),
        other => Err(InddError::InvalidIdml(format!(
            "invalid endian value for {name}: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{InddLimits, InddObjectRecord, build_synthetic_indd, parse_indd_bytes};
    use crate::idml_xml::{emit_idml_story_xml, escape_xml};

    fn sample_doc() -> Result<InddDocument, InddError> {
        let objects = vec![
            InddObjectRecord {
                object_id: 1,
                class_id: 2,
                payload: b"abc".to_vec(),
            },
            InddObjectRecord {
                object_id: 2,
                class_id: 4,
                payload: b"xyz".to_vec(),
            },
        ];
        let bytes = build_synthetic_indd(InddEndian::Little, 5, 11, &objects)?;
        parse_indd_bytes(&bytes, &InddLimits::default())
    }

    #[test]
    fn xml_escape_unescape_roundtrip_and_reject_bad_entities() -> Result<(), InddError> {
        let samples = [
            "plain text",
            "A & B <tag attr=\"val\"> 'single'",
            "&amp; &lt; &gt; &quot; &apos;",
            "multi\nline\ttext",
        ];
        for s in samples {
            let escaped = escape_xml(s);
            let roundtripped = unescape_xml(&escaped)?;
            assert_eq!(roundtripped, s);
        }

        assert!(unescape_xml("bad &unknown; entity").is_err());
        assert!(unescape_xml("unterminated &amp").is_err());
        assert!(unescape_xml("bare & here").is_err());
        assert!(unescape_xml("numeric &#65;").is_err());
        Ok(())
    }

    #[test]
    fn full_indd_to_idml_byte_identical_roundtrip() -> Result<(), InddError> {
        let doc = sample_doc()?;
        let p1 = ["Alpha & <Beta>", "Line \"2\" with 'quotes'"];
        let p2 = ["Body of second story", "End <tag/> & more"];
        let p3 = ["Collision path story"];
        let stories: [(&str, &[&str]); 3] = [
            ("u1-intro", &p1),
            ("../../etc/passwd", &p2),
            ("../etc/passwd", &p3),
        ];

        let (emitted, parsed, re_emitted) = roundtrip_idml_package(&doc, &stories)?;
        assert_eq!(emitted, re_emitted);
        assert_eq!(parsed.mimetype, IDML_CLEAN_MIMETYPE);
        assert_eq!(parsed.rootfile_path, "designmap.xml");
        assert_eq!(parsed.designmap.active_master_index, 1);
        assert_eq!(parsed.designmap.sequence_number, 11);
        assert_eq!(parsed.designmap.endian, InddEndian::Little);
        assert_eq!(parsed.designmap.object_stream_endian, InddEndian::Little);
        assert_eq!(parsed.designmap.object_count, 2);
        assert_eq!(parsed.stories.len(), 3);
        assert_eq!(parsed.stories[0].id, "u1-intro");
        assert_eq!(parsed.stories[0].archive_path, "Stories/Story_u1-intro.xml");
        assert_eq!(
            parsed.stories[0].paragraphs,
            vec![
                "Alpha & <Beta>".to_string(),
                "Line \"2\" with 'quotes'".to_string()
            ]
        );
        assert_eq!(parsed.stories[1].id, "../../etc/passwd");
        assert_eq!(
            parsed.stories[1].archive_path,
            "Stories/Story_etcpasswd.xml"
        );
        assert_eq!(parsed.stories[2].id, "../etc/passwd");
        assert_eq!(
            parsed.stories[2].archive_path,
            "Stories/Story_etcpasswd_2.xml"
        );
        Ok(())
    }

    #[test]
    fn hostile_idml_manifests_fail_closed() -> Result<(), InddError> {
        let doc = sample_doc()?;
        let p1 = ["Hello"];
        let base = emit_idml_package_manifest(&doc, &[("s1", &p1)]);

        // Bad mimetype.
        let mut bad_mime = base.clone();
        bad_mime.insert("mimetype".to_string(), "application/evil".to_string());
        assert!(parse_idml_package_manifest(&bad_mime).is_err());

        // Traversal in container.xml.
        let mut bad_container = base.clone();
        if let Some(val) = bad_container.get_mut("META-INF/container.xml") {
            *val = val.replace("designmap.xml", "../secret.xml");
        }
        assert!(parse_idml_package_manifest(&bad_container).is_err());

        // Traversal in designmap.xml.
        let mut bad_designmap = base.clone();
        if let Some(val) = bad_designmap.get_mut("designmap.xml") {
            *val = val.replace("Stories/Story_s1.xml", "../etc/passwd");
        }
        assert!(parse_idml_package_manifest(&bad_designmap).is_err());

        // Missing story entry.
        let mut missing_story = base.clone();
        missing_story.remove("Stories/Story_s1.xml");
        assert!(parse_idml_package_manifest(&missing_story).is_err());

        // Unclosed <Content> tag.
        let mut unclosed_story = base.clone();
        unclosed_story.insert(
            "Stories/Story_s1.xml".to_string(),
            emit_idml_story_xml("s1", &["ok"]).replace("</Content>", ""),
        );
        assert!(parse_idml_package_manifest(&unclosed_story).is_err());

        // Oversize entry.
        let mut oversize = base;
        oversize.insert(
            "Stories/Story_s1.xml".to_string(),
            "x".repeat(MAX_IDML_ENTRY_BYTES + 1),
        );
        assert!(parse_idml_package_manifest(&oversize).is_err());

        Ok(())
    }

    #[test]
    fn big_endian_designmap_roundtrips() -> Result<(), InddError> {
        let bytes = build_synthetic_indd(InddEndian::Big, 42, 7, &[])?;
        let doc = parse_indd_bytes(&bytes, &InddLimits::default())?;
        let p = ["Big endian content"];
        let (emitted, parsed, re_emitted) = roundtrip_idml_package(&doc, &[("be", &p)])?;
        assert_eq!(emitted, re_emitted);
        assert_eq!(parsed.designmap.active_master_index, 0);
        assert_eq!(parsed.designmap.endian, InddEndian::Big);
        assert_eq!(parsed.designmap.object_stream_endian, InddEndian::Big);
        Ok(())
    }
}

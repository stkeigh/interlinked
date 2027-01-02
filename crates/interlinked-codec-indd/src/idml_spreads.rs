//! Clean-room IDML spread geometry, paragraph style XML codecs, and full package
//! round-trip verification with `ParentStory` referential integrity checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::InddError;
use crate::container::InddDocument;
use crate::idml_roundtrip::{
    check_entry_size, extract_element_parts, extract_xml_attr, find_tag_end,
    parse_idml_package_manifest, validate_archive_path,
};
use crate::idml_xml::{
    IDML_PACKAGING_NS, emit_idml_package_manifest, escape_xml, sanitize_story_filename_id,
};

/// Canonical archive path for the package paragraph styles resource.
pub const IDML_STYLES_PATH: &str = "Resources/Styles.xml";

/// Maximum number of `<idPkg:Spread>` entries allowed in a single IDML package.
pub const MAX_IDML_SPREADS: usize = 512;

/// Maximum number of `<Page>` elements allowed in a single spread.
pub const MAX_IDML_PAGES_PER_SPREAD: usize = 64;

/// Maximum number of `<TextFrame>` elements allowed in a single spread.
pub const MAX_IDML_FRAMES_PER_SPREAD: usize = 1_024;

/// Maximum number of `<ParagraphStyle>` entries allowed in `Resources/Styles.xml`.
pub const MAX_IDML_STYLES: usize = 1_024;

/// Page geometry within an IDML spread.
///
/// `bounds_pt` uses `[y0, x0, y1, x1]` ordering in points, with all values finite,
/// `x0 < x1`, and `y0 < y1`.
#[derive(Debug, Clone, PartialEq)]
pub struct IdmlPageGeom {
    pub id: String,
    pub bounds_pt: [f64; 4],
}

/// Text frame placed on an IDML spread and linked to a story.
#[derive(Debug, Clone, PartialEq)]
pub struct IdmlTextFrame {
    pub id: String,
    pub parent_story: String,
    pub bounds_pt: [f64; 4],
    pub applied_style: String,
}

/// Input specification for a single IDML spread XML document.
#[derive(Debug, Clone, PartialEq)]
pub struct IdmlSpreadSpec {
    pub id: String,
    pub pages: Vec<IdmlPageGeom>,
    pub text_frames: Vec<IdmlTextFrame>,
}

/// Paragraph style definition emitted into `Resources/Styles.xml`.
#[derive(Debug, Clone, PartialEq)]
pub struct IdmlStyleSpec {
    pub name: String,
    pub font_size_pt: f64,
    pub leading_pt: f64,
}

/// Parsed IDML spread XML document.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedIdmlSpread {
    pub id: String,
    pub pages: Vec<IdmlPageGeom>,
    pub text_frames: Vec<IdmlTextFrame>,
}

/// Verification summary returned by [`verify_full_idml_roundtrip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullIdmlRoundtripReport {
    pub entry_count: usize,
    pub story_count: usize,
    pub spread_count: usize,
    pub style_count: usize,
    pub text_frame_count: usize,
    pub byte_identical: bool,
}

/// Emits a validated, well-formed IDML spread XML document.
pub fn emit_idml_spread_xml(spec: &IdmlSpreadSpec) -> Result<String, InddError> {
    validate_non_empty("spread id", &spec.id)?;
    if spec.pages.len() > MAX_IDML_PAGES_PER_SPREAD {
        return Err(InddError::InvalidIdml(format!(
            "page count exceeds MAX_IDML_PAGES_PER_SPREAD ({MAX_IDML_PAGES_PER_SPREAD})"
        )));
    }
    if spec.text_frames.len() > MAX_IDML_FRAMES_PER_SPREAD {
        return Err(InddError::InvalidIdml(format!(
            "text frame count exceeds MAX_IDML_FRAMES_PER_SPREAD ({MAX_IDML_FRAMES_PER_SPREAD})"
        )));
    }

    let escaped_id = escape_xml(&spec.id);
    let mut xml = String::with_capacity(256 + (spec.pages.len() + spec.text_frames.len()) * 128);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let _ = writeln!(
        xml,
        "<idPkg:Spread xmlns:idPkg=\"{IDML_PACKAGING_NS}\" DOMVersion=\"1.0\">"
    );
    let _ = writeln!(xml, "  <Spread Self=\"{escaped_id}\">");

    for page in &spec.pages {
        write_page_element(&mut xml, page)?;
    }
    for frame in &spec.text_frames {
        write_text_frame_element(&mut xml, frame)?;
    }

    xml.push_str("  </Spread>\n");
    xml.push_str("</idPkg:Spread>\n");
    check_entry_size("spread XML", &xml)?;
    Ok(xml)
}

/// Parses and validates an IDML spread XML document.
pub fn parse_idml_spread_xml(xml: &str) -> Result<ParsedIdmlSpread, InddError> {
    check_entry_size("spread XML", xml)?;

    let (_, pkg_body) = extract_element_parts(xml, "<idPkg:Spread", "</idPkg:Spread>")?;
    verify_trailing_empty(xml, "</idPkg:Spread>")?;

    let (spread_tag, spread_body) = extract_element_parts(pkg_body, "<Spread", "</Spread>")?;
    verify_inner_root(pkg_body, "<Spread", "</Spread>")?;

    let id = extract_xml_attr(spread_tag, "Self")?;
    validate_non_empty("spread Self", &id)?;

    let mut pages = Vec::new();
    let mut text_frames = Vec::new();
    for (name, tag) in split_self_closing_elements(spread_body, &["Page", "TextFrame"])? {
        match name {
            "Page" => {
                if pages.len() >= MAX_IDML_PAGES_PER_SPREAD {
                    return Err(InddError::InvalidIdml(format!(
                        "page count exceeds MAX_IDML_PAGES_PER_SPREAD ({MAX_IDML_PAGES_PER_SPREAD})"
                    )));
                }
                pages.push(parse_page_tag(tag)?);
            }
            "TextFrame" => {
                if text_frames.len() >= MAX_IDML_FRAMES_PER_SPREAD {
                    return Err(InddError::InvalidIdml(format!(
                        "text frame count exceeds MAX_IDML_FRAMES_PER_SPREAD ({MAX_IDML_FRAMES_PER_SPREAD})"
                    )));
                }
                text_frames.push(parse_text_frame_tag(tag)?);
            }
            other => {
                return Err(InddError::InvalidIdml(format!(
                    "unexpected element <{other}> inside <Spread>"
                )));
            }
        }
    }

    Ok(ParsedIdmlSpread {
        id,
        pages,
        text_frames,
    })
}

/// Emits a validated, well-formed IDML `Resources/Styles.xml` document.
pub fn emit_idml_styles_xml(styles: &[IdmlStyleSpec]) -> Result<String, InddError> {
    if styles.len() > MAX_IDML_STYLES {
        return Err(InddError::InvalidIdml(format!(
            "style count exceeds MAX_IDML_STYLES ({MAX_IDML_STYLES})"
        )));
    }

    let mut xml = String::with_capacity(256 + styles.len() * 128);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n");
    let _ = writeln!(
        xml,
        "<idPkg:Styles xmlns:idPkg=\"{IDML_PACKAGING_NS}\" DOMVersion=\"1.0\">"
    );
    xml.push_str("  <RootParagraphStyleGroup Self=\"RootParagraphStyleGroup\">\n");

    for style in styles {
        write_style_element(&mut xml, style)?;
    }

    xml.push_str("  </RootParagraphStyleGroup>\n");
    xml.push_str("</idPkg:Styles>\n");
    check_entry_size(IDML_STYLES_PATH, &xml)?;
    Ok(xml)
}

/// Parses and validates an IDML `Resources/Styles.xml` document.
pub fn parse_idml_styles_xml(xml: &str) -> Result<Vec<IdmlStyleSpec>, InddError> {
    check_entry_size(IDML_STYLES_PATH, xml)?;

    let (_, pkg_body) = extract_element_parts(xml, "<idPkg:Styles", "</idPkg:Styles>")?;
    verify_trailing_empty(xml, "</idPkg:Styles>")?;

    let (_, group_body) = extract_element_parts(
        pkg_body,
        "<RootParagraphStyleGroup",
        "</RootParagraphStyleGroup>",
    )?;
    verify_inner_root(
        pkg_body,
        "<RootParagraphStyleGroup",
        "</RootParagraphStyleGroup>",
    )?;

    let elements = split_self_closing_elements(group_body, &["ParagraphStyle"])?;
    if elements.len() > MAX_IDML_STYLES {
        return Err(InddError::InvalidIdml(format!(
            "style count exceeds MAX_IDML_STYLES ({MAX_IDML_STYLES})"
        )));
    }

    let mut styles = Vec::with_capacity(elements.len());
    for (_, tag) in elements {
        styles.push(parse_style_tag(tag)?);
    }
    Ok(styles)
}

/// Emits a full clean-room IDML package manifest including `Resources/Styles.xml`
/// and `Spreads/Spread_*.xml`, registering them in `designmap.xml` while validating
/// geometry bounds, style metrics, and `ParentStory` referential integrity.
pub fn emit_full_idml_package(
    doc: &InddDocument,
    stories: &[(&str, &[&str])],
    spreads: &[IdmlSpreadSpec],
    styles: &[IdmlStyleSpec],
) -> Result<BTreeMap<String, String>, InddError> {
    if spreads.len() > MAX_IDML_SPREADS {
        return Err(InddError::InvalidIdml(format!(
            "spread count exceeds MAX_IDML_SPREADS ({MAX_IDML_SPREADS})"
        )));
    }

    let story_ids: BTreeSet<&str> = stories.iter().map(|&(id, _)| id).collect();
    validate_parent_story_integrity(spreads, &story_ids)?;

    let mut manifest = emit_idml_package_manifest(doc, stories);
    let styles_xml = emit_idml_styles_xml(styles)?;
    manifest.insert(IDML_STYLES_PATH.to_string(), styles_xml);

    let mut used_spread_ids: BTreeSet<String> = BTreeSet::new();
    let mut spread_paths: Vec<String> = Vec::with_capacity(spreads.len());
    for spread in spreads {
        let unique_id = allocate_unique_spread_id(&mut used_spread_ids, &spread.id);
        let entry_path = format!("Spreads/Spread_{unique_id}.xml");
        validate_archive_path(&entry_path)?;
        let spread_xml = emit_idml_spread_xml(spread)?;
        manifest.insert(entry_path.clone(), spread_xml);
        spread_paths.push(entry_path);
    }

    augment_designmap(&mut manifest, &spread_paths)?;
    Ok(manifest)
}

/// Emits a full IDML package manifest, parses back its base stories, styles, and spreads,
/// verifies `ParentStory` referential integrity, re-emits canonically, and checks
/// byte-for-byte manifest parity.
pub fn verify_full_idml_roundtrip(
    doc: &InddDocument,
    stories: &[(&str, &[&str])],
    spreads: &[IdmlSpreadSpec],
    styles: &[IdmlStyleSpec],
) -> Result<(BTreeMap<String, String>, FullIdmlRoundtripReport), InddError> {
    let emitted = emit_full_idml_package(doc, stories, spreads, styles)?;
    let parsed_base = parse_idml_package_manifest(&emitted)?;

    let designmap_xml = emitted
        .get(&parsed_base.rootfile_path)
        .ok_or_else(|| InddError::InvalidIdml("missing designmap entry".to_string()))?;
    let (_, doc_body) = extract_element_parts(designmap_xml, "<Document", "</Document>")?;

    let styles_refs = parse_pkg_refs(doc_body, "<idPkg:Styles", 1)?;
    if styles_refs.as_slice() != [IDML_STYLES_PATH] {
        return Err(InddError::InvalidIdml(format!(
            "designmap must reference {IDML_STYLES_PATH} exactly once"
        )));
    }
    let styles_xml = emitted
        .get(IDML_STYLES_PATH)
        .ok_or_else(|| InddError::InvalidIdml(format!("missing {IDML_STYLES_PATH}")))?;
    let parsed_styles = parse_idml_styles_xml(styles_xml)?;

    let spread_refs = parse_pkg_refs(doc_body, "<idPkg:Spread", MAX_IDML_SPREADS)?;
    let parsed_spreads = parse_referenced_spreads(&emitted, &spread_refs)?;

    let story_ids: BTreeSet<&str> = parsed_base.stories.iter().map(|s| s.id.as_str()).collect();
    let re_spreads: Vec<IdmlSpreadSpec> = parsed_spreads
        .into_iter()
        .map(|s| IdmlSpreadSpec {
            id: s.id,
            pages: s.pages,
            text_frames: s.text_frames,
        })
        .collect();
    validate_parent_story_integrity(&re_spreads, &story_ids)?;

    let para_slices: Vec<Vec<&str>> = parsed_base
        .stories
        .iter()
        .map(|s| s.paragraphs.iter().map(String::as_str).collect())
        .collect();
    let re_stories: Vec<(&str, &[&str])> = parsed_base
        .stories
        .iter()
        .zip(para_slices.iter())
        .map(|(s, paras)| (s.id.as_str(), paras.as_slice()))
        .collect();

    let re_emitted = emit_full_idml_package(doc, &re_stories, &re_spreads, &parsed_styles)?;
    let byte_identical = re_emitted == emitted;
    if !byte_identical {
        return Err(InddError::InvalidIdml(
            "re-emitted full IDML manifest does not match original byte-for-byte".to_string(),
        ));
    }

    let text_frame_count: usize = re_spreads.iter().map(|s| s.text_frames.len()).sum();
    let report = FullIdmlRoundtripReport {
        entry_count: emitted.len(),
        story_count: parsed_base.stories.len(),
        spread_count: re_spreads.len(),
        style_count: parsed_styles.len(),
        text_frame_count,
        byte_identical,
    };
    Ok((emitted, report))
}

fn validate_non_empty(label: &str, value: &str) -> Result<(), InddError> {
    if value.trim().is_empty() {
        return Err(InddError::InvalidIdml(format!("{label} must be non-empty")));
    }
    Ok(())
}

fn validate_bounds_pt(label: &str, bounds: [f64; 4]) -> Result<(), InddError> {
    let [y0, x0, y1, x1] = bounds;
    if !bounds.iter().all(|v| v.is_finite()) {
        return Err(InddError::InvalidIdml(format!(
            "{label} bounds must be finite numbers"
        )));
    }
    if !(y0 < y1 && x0 < x1) {
        return Err(InddError::InvalidIdml(format!(
            "{label} bounds must satisfy y0 < y1 and x0 < x1, got [{y0}, {x0}, {y1}, {x1}]"
        )));
    }
    Ok(())
}

fn validate_positive_finite(label: &str, value: f64) -> Result<(), InddError> {
    if !value.is_finite() || value <= 0.0 {
        return Err(InddError::InvalidIdml(format!(
            "{label} must be finite and positive, got {value}"
        )));
    }
    Ok(())
}

fn validate_parent_story_integrity(
    spreads: &[IdmlSpreadSpec],
    story_ids: &BTreeSet<&str>,
) -> Result<(), InddError> {
    for spread in spreads {
        for frame in &spread.text_frames {
            validate_non_empty("text frame ParentStory", &frame.parent_story)?;
            if !story_ids.contains(frame.parent_story.as_str()) {
                return Err(InddError::InvalidIdml(format!(
                    "dangling ParentStory reference '{}' on text frame '{}'",
                    frame.parent_story, frame.id
                )));
            }
        }
    }
    Ok(())
}

fn write_page_element(xml: &mut String, page: &IdmlPageGeom) -> Result<(), InddError> {
    validate_non_empty("page id", &page.id)?;
    validate_bounds_pt("page", page.bounds_pt)?;
    let [y0, x0, y1, x1] = page.bounds_pt;
    let escaped_id = escape_xml(&page.id);
    let _ = writeln!(
        xml,
        "    <Page Self=\"{escaped_id}\" GeometricBounds=\"{y0} {x0} {y1} {x1}\"/>"
    );
    Ok(())
}

fn write_text_frame_element(xml: &mut String, frame: &IdmlTextFrame) -> Result<(), InddError> {
    validate_non_empty("text frame id", &frame.id)?;
    validate_non_empty("text frame ParentStory", &frame.parent_story)?;
    validate_non_empty("text frame applied style", &frame.applied_style)?;
    validate_bounds_pt("text frame", frame.bounds_pt)?;
    let [y0, x0, y1, x1] = frame.bounds_pt;
    let _ = writeln!(
        xml,
        "    <TextFrame Self=\"{id}\" ParentStory=\"{story}\" \
         GeometricBounds=\"{y0} {x0} {y1} {x1}\" AppliedStyle=\"{style}\"/>",
        id = escape_xml(&frame.id),
        story = escape_xml(&frame.parent_story),
        style = escape_xml(&frame.applied_style),
    );
    Ok(())
}

fn write_style_element(xml: &mut String, style: &IdmlStyleSpec) -> Result<(), InddError> {
    validate_non_empty("style name", &style.name)?;
    validate_positive_finite("font_size_pt", style.font_size_pt)?;
    validate_positive_finite("leading_pt", style.leading_pt)?;
    let escaped_name = escape_xml(&style.name);
    let _ = writeln!(
        xml,
        "    <ParagraphStyle Self=\"ParagraphStyle/{escaped_name}\" Name=\"{escaped_name}\" \
         PointSize=\"{size}\" Leading=\"{leading}\"/>",
        size = style.font_size_pt,
        leading = style.leading_pt,
    );
    Ok(())
}

fn parse_page_tag(tag: &str) -> Result<IdmlPageGeom, InddError> {
    let id = extract_xml_attr(tag, "Self")?;
    validate_non_empty("page Self", &id)?;
    let bounds_pt = parse_bounds_attr(tag, "GeometricBounds", "page")?;
    Ok(IdmlPageGeom { id, bounds_pt })
}

fn parse_text_frame_tag(tag: &str) -> Result<IdmlTextFrame, InddError> {
    let id = extract_xml_attr(tag, "Self")?;
    let parent_story = extract_xml_attr(tag, "ParentStory")?;
    let applied_style = extract_xml_attr(tag, "AppliedStyle")?;
    validate_non_empty("text frame Self", &id)?;
    validate_non_empty("text frame ParentStory", &parent_story)?;
    validate_non_empty("text frame AppliedStyle", &applied_style)?;
    let bounds_pt = parse_bounds_attr(tag, "GeometricBounds", "text frame")?;
    Ok(IdmlTextFrame {
        id,
        parent_story,
        bounds_pt,
        applied_style,
    })
}

fn parse_style_tag(tag: &str) -> Result<IdmlStyleSpec, InddError> {
    let self_attr = extract_xml_attr(tag, "Self")?;
    let name = extract_xml_attr(tag, "Name")?;
    validate_non_empty("style Name", &name)?;
    let expected_self = format!("ParagraphStyle/{name}");
    if self_attr != expected_self {
        return Err(InddError::InvalidIdml(format!(
            "ParagraphStyle Self '{self_attr}' does not match expected '{expected_self}'"
        )));
    }
    let font_size_pt = parse_positive_f64_attr(tag, "PointSize")?;
    let leading_pt = parse_positive_f64_attr(tag, "Leading")?;
    Ok(IdmlStyleSpec {
        name,
        font_size_pt,
        leading_pt,
    })
}

fn parse_bounds_attr(tag: &str, attr_name: &str, label: &str) -> Result<[f64; 4], InddError> {
    let raw = extract_xml_attr(tag, attr_name)?;
    let parts: Vec<&str> = raw.split_ascii_whitespace().collect();
    if parts.len() != 4 {
        return Err(InddError::InvalidIdml(format!(
            "{label} {attr_name} must contain exactly 4 numbers, got {}",
            parts.len()
        )));
    }
    let mut bounds = [0.0_f64; 4];
    for (slot, token) in bounds.iter_mut().zip(parts.iter()) {
        *slot = token.parse::<f64>().map_err(|_| {
            InddError::InvalidIdml(format!("invalid float in {attr_name}: {token}"))
        })?;
    }
    validate_bounds_pt(label, bounds)?;
    Ok(bounds)
}

fn parse_positive_f64_attr(tag: &str, attr_name: &str) -> Result<f64, InddError> {
    let raw = extract_xml_attr(tag, attr_name)?;
    let val = raw
        .parse::<f64>()
        .map_err(|_| InddError::InvalidIdml(format!("invalid float for {attr_name}: {raw}")))?;
    validate_positive_finite(attr_name, val)?;
    Ok(val)
}

fn split_self_closing_elements<'a>(
    body: &'a str,
    allowed: &[&str],
) -> Result<Vec<(&'a str, &'a str)>, InddError> {
    let mut elements = Vec::new();
    let mut rest = body;

    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if !rest.starts_with('<') {
            return Err(InddError::InvalidIdml(
                "unexpected text content between XML elements".to_string(),
            ));
        }
        let tag_end = find_tag_end(rest, 0)?;
        let tag = &rest[..tag_end];
        if !tag.ends_with("/>") {
            return Err(InddError::InvalidIdml(format!(
                "expected self-closing element, got {tag}"
            )));
        }
        let inner = &tag[1..tag.len() - 2];
        let name = inner.split_ascii_whitespace().next().unwrap_or_default();
        if !allowed.contains(&name) {
            return Err(InddError::InvalidIdml(format!(
                "unexpected element <{name}/>"
            )));
        }
        elements.push((name, tag));
        rest = &rest[tag_end..];
    }

    Ok(elements)
}

fn verify_trailing_empty(xml: &str, close_tag: &str) -> Result<(), InddError> {
    let pos = xml
        .find(close_tag)
        .ok_or_else(|| InddError::InvalidIdml(format!("missing closing tag {close_tag}")))?;
    if !xml[pos + close_tag.len()..].trim().is_empty() {
        return Err(InddError::InvalidIdml(format!(
            "unexpected trailing content after {close_tag}"
        )));
    }
    Ok(())
}

fn verify_inner_root(
    container_body: &str,
    open_prefix: &str,
    close_tag: &str,
) -> Result<(), InddError> {
    let open_pos = container_body
        .find(open_prefix)
        .ok_or_else(|| InddError::InvalidIdml(format!("missing opening tag {open_prefix}")))?;
    if !container_body[..open_pos].trim().is_empty() {
        return Err(InddError::InvalidIdml(format!(
            "unexpected content before {open_prefix}"
        )));
    }
    verify_trailing_empty(container_body, close_tag)
}

fn allocate_unique_spread_id(used_ids: &mut BTreeSet<String>, raw_id: &str) -> String {
    let sanitized = sanitize_story_filename_id(raw_id);
    let base = if sanitized == "story" && !raw_id.contains("story") {
        "spread".to_string()
    } else {
        sanitized
    };
    if used_ids.insert(base.clone()) {
        return base;
    }

    let mut suffix: usize = 2;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn augment_designmap(
    manifest: &mut BTreeMap<String, String>,
    spread_paths: &[String],
) -> Result<(), InddError> {
    let designmap = manifest
        .get_mut("designmap.xml")
        .ok_or_else(|| InddError::InvalidIdml("missing designmap.xml entry".to_string()))?;
    let suffix = "</Document>\n";
    let Some(base) = designmap.strip_suffix(suffix) else {
        return Err(InddError::InvalidIdml(
            "designmap.xml missing closing </Document>".to_string(),
        ));
    };

    let mut updated = String::with_capacity(designmap.len() + 64 + spread_paths.len() * 48);
    updated.push_str(base);
    let _ = writeln!(
        updated,
        "  <idPkg:Styles src=\"{}\"/>",
        escape_xml(IDML_STYLES_PATH)
    );
    for path in spread_paths {
        let _ = writeln!(updated, "  <idPkg:Spread src=\"{}\"/>", escape_xml(path));
    }
    updated.push_str(suffix);
    check_entry_size("designmap.xml", &updated)?;
    *designmap = updated;
    Ok(())
}

fn parse_pkg_refs(body: &str, needle: &str, max: usize) -> Result<Vec<String>, InddError> {
    let mut srcs = Vec::new();
    let mut rest = body;

    while let Some(idx) = rest.find(needle) {
        let after_name = &rest[idx + needle.len()..];
        if !after_name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_whitespace() || ch == '/' || ch == '>')
        {
            return Err(InddError::InvalidIdml(format!(
                "malformed {needle}> tag in designmap.xml"
            )));
        }
        let tag_end = find_tag_end(rest, idx)?;
        let tag = &rest[idx..tag_end];
        let src = extract_xml_attr(tag, "src")?;
        validate_archive_path(&src)?;
        if srcs.len() >= max {
            return Err(InddError::InvalidIdml(format!(
                "{needle}> count exceeds limit ({max})"
            )));
        }
        srcs.push(src);
        rest = &rest[tag_end..];
    }

    Ok(srcs)
}

fn parse_referenced_spreads(
    manifest: &BTreeMap<String, String>,
    spread_refs: &[String],
) -> Result<Vec<ParsedIdmlSpread>, InddError> {
    let mut parsed = Vec::with_capacity(spread_refs.len());
    for src in spread_refs {
        let spread_xml = manifest
            .get(src)
            .ok_or_else(|| InddError::InvalidIdml(format!("missing spread entry: {src}")))?;
        parsed.push(parse_idml_spread_xml(spread_xml)?);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::{InddLimits, InddObjectRecord, build_synthetic_indd, parse_indd_bytes};
    use crate::header::InddEndian;

    fn sample_doc() -> Result<InddDocument, InddError> {
        let objects = vec![
            InddObjectRecord {
                object_id: 10,
                class_id: 1,
                payload: b"page-tree".to_vec(),
            },
            InddObjectRecord {
                object_id: 20,
                class_id: 2,
                payload: b"story-data".to_vec(),
            },
        ];
        let bytes = build_synthetic_indd(InddEndian::Little, 4, 15, &objects)?;
        parse_indd_bytes(&bytes, &InddLimits::default())
    }

    fn sample_styles() -> Vec<IdmlStyleSpec> {
        vec![
            IdmlStyleSpec {
                name: "Heading & \"Title\" <1>".to_string(),
                font_size_pt: 24.5,
                leading_pt: 28.0,
            },
            IdmlStyleSpec {
                name: "Body 'Copy'".to_string(),
                font_size_pt: 10.5,
                leading_pt: 14.0,
            },
        ]
    }

    fn sample_spreads() -> Vec<IdmlSpreadSpec> {
        vec![
            IdmlSpreadSpec {
                id: "sp/1&<alpha>".to_string(),
                pages: vec![
                    IdmlPageGeom {
                        id: "p1".to_string(),
                        bounds_pt: [0.0, 0.0, 792.0, 612.0],
                    },
                    IdmlPageGeom {
                        id: "p2".to_string(),
                        bounds_pt: [0.0, 612.0, 792.0, 1224.0],
                    },
                ],
                text_frames: vec![
                    IdmlTextFrame {
                        id: "tf-1".to_string(),
                        parent_story: "story-a".to_string(),
                        bounds_pt: [36.0, 36.0, 300.0, 576.0],
                        applied_style: "Heading & \"Title\" <1>".to_string(),
                    },
                    IdmlTextFrame {
                        id: "tf-2".to_string(),
                        parent_story: "story-b".to_string(),
                        bounds_pt: [320.0, 648.0, 756.0, 1188.0],
                        applied_style: "Body 'Copy'".to_string(),
                    },
                ],
            },
            IdmlSpreadSpec {
                id: "sp2".to_string(),
                pages: vec![IdmlPageGeom {
                    id: "p3".to_string(),
                    bounds_pt: [0.0, 0.0, 792.0, 612.0],
                }],
                text_frames: vec![IdmlTextFrame {
                    id: "tf-3".to_string(),
                    parent_story: "story-b".to_string(),
                    bounds_pt: [72.0, 72.0, 720.0, 540.0],
                    applied_style: "Body 'Copy'".to_string(),
                }],
            },
        ]
    }

    #[test]
    fn spread_and_styles_xml_roundtrip_with_special_chars() -> Result<(), InddError> {
        let styles = sample_styles();
        let styles_xml = emit_idml_styles_xml(&styles)?;
        let parsed_styles = parse_idml_styles_xml(&styles_xml)?;
        assert_eq!(parsed_styles, styles);
        let re_styles_xml = emit_idml_styles_xml(&parsed_styles)?;
        assert_eq!(re_styles_xml, styles_xml);

        let spread = sample_spreads().remove(0);
        let spread_xml = emit_idml_spread_xml(&spread)?;
        let parsed_spread = parse_idml_spread_xml(&spread_xml)?;
        assert_eq!(parsed_spread.id, spread.id);
        assert_eq!(parsed_spread.pages, spread.pages);
        assert_eq!(parsed_spread.text_frames, spread.text_frames);

        let re_spread = IdmlSpreadSpec {
            id: parsed_spread.id,
            pages: parsed_spread.pages,
            text_frames: parsed_spread.text_frames,
        };
        assert_eq!(emit_idml_spread_xml(&re_spread)?, spread_xml);
        Ok(())
    }

    #[test]
    fn full_idml_package_roundtrip_is_byte_identical() -> Result<(), InddError> {
        let doc = sample_doc()?;
        let p_a = ["Title & <Intro>", "Subtitle \"one\""];
        let p_b = ["Body line 1", "Body line 2 'ok'"];
        let stories: [(&str, &[&str]); 2] = [("story-a", &p_a), ("story-b", &p_b)];
        let spreads = sample_spreads();
        let styles = sample_styles();

        let (manifest, report) = verify_full_idml_roundtrip(&doc, &stories, &spreads, &styles)?;
        assert!(report.byte_identical);
        assert_eq!(report.story_count, 2);
        assert_eq!(report.spread_count, 2);
        assert_eq!(report.style_count, 2);
        assert_eq!(report.text_frame_count, 3);
        // mimetype + container + designmap + 2 stories + Styles + 2 spreads = 8
        assert_eq!(report.entry_count, 8);
        assert_eq!(manifest.len(), 8);
        assert!(manifest.contains_key(IDML_STYLES_PATH));

        // Base manifest parser stays cleanly compatible with augmented designmap.xml.
        let base_parsed = parse_idml_package_manifest(&manifest)?;
        assert_eq!(base_parsed.stories.len(), 2);

        // Ensure archive keys remain traversal-safe and vendor-free.
        let vendor_a = String::from_utf8_lossy(&[0x61, 0x64, 0x6f, 0x62, 0x65]).into_owned();
        let vendor_b =
            String::from_utf8_lossy(&[0x69, 0x6e, 0x64, 0x65, 0x73, 0x69, 0x67, 0x6e]).into_owned();
        for (key, val) in &manifest {
            assert!(!key.contains(".."));
            let lower = val.to_ascii_lowercase();
            assert!(!lower.contains(&vendor_a) && !lower.contains(&vendor_b));
        }
        Ok(())
    }

    #[test]
    fn dangling_parent_story_is_rejected() -> Result<(), InddError> {
        let doc = sample_doc()?;
        let p_a = ["Only story A"];
        let stories: [(&str, &[&str]); 1] = [("story-a", &p_a)];
        let spreads = sample_spreads();
        let styles = sample_styles();

        let err = emit_full_idml_package(&doc, &stories, &spreads, &styles);
        assert!(matches!(err, Err(InddError::InvalidIdml(_))));
        Ok(())
    }

    #[test]
    fn invalid_bounds_and_style_metrics_are_rejected() {
        let bad_bounds_cases = [
            [10.0, 0.0, 10.0, 100.0],
            [0.0, 100.0, 10.0, 50.0],
            [f64::NAN, 0.0, 10.0, 10.0],
            [0.0, 0.0, f64::INFINITY, 10.0],
        ];
        for bounds_pt in bad_bounds_cases {
            let spread = IdmlSpreadSpec {
                id: "sp-bad".to_string(),
                pages: vec![IdmlPageGeom {
                    id: "p1".to_string(),
                    bounds_pt,
                }],
                text_frames: Vec::new(),
            };
            assert!(emit_idml_spread_xml(&spread).is_err());
        }

        let bad_styles = [
            IdmlStyleSpec {
                name: "ZeroSize".to_string(),
                font_size_pt: 0.0,
                leading_pt: 12.0,
            },
            IdmlStyleSpec {
                name: "NegLead".to_string(),
                font_size_pt: 12.0,
                leading_pt: -1.0,
            },
            IdmlStyleSpec {
                name: "NanSize".to_string(),
                font_size_pt: f64::NAN,
                leading_pt: 12.0,
            },
            IdmlStyleSpec {
                name: "InfLead".to_string(),
                font_size_pt: 12.0,
                leading_pt: f64::INFINITY,
            },
            IdmlStyleSpec {
                name: "   ".to_string(),
                font_size_pt: 12.0,
                leading_pt: 14.0,
            },
        ];
        for style in bad_styles {
            assert!(emit_idml_styles_xml(&[style]).is_err());
        }
    }

    #[test]
    fn malformed_and_unclosed_xml_are_rejected() -> Result<(), InddError> {
        let valid_spread = emit_idml_spread_xml(&sample_spreads().remove(1))?;
        assert!(parse_idml_spread_xml(&valid_spread.replace("</Spread>", "")).is_err());
        assert!(parse_idml_spread_xml(&valid_spread.replace("/>", ">")).is_err());
        assert!(parse_idml_spread_xml(&format!("{valid_spread}<extra/>")).is_err());
        assert!(
            parse_idml_spread_xml(&valid_spread.replace("0 0 792 612", "0 0 NaN 612")).is_err()
        );
        assert!(parse_idml_spread_xml(&valid_spread.replace("0 0 792 612", "0 0 792")).is_err());

        let valid_styles = emit_idml_styles_xml(&sample_styles())?;
        assert!(
            parse_idml_styles_xml(&valid_styles.replace("</RootParagraphStyleGroup>", "")).is_err()
        );
        assert!(
            parse_idml_styles_xml(&valid_styles.replace("PointSize=\"24.5\"", "PointSize=\"0\""))
                .is_err()
        );
        assert!(
            parse_idml_styles_xml(&valid_styles.replace("Self=\"ParagraphStyle/", "Self=\"Wrong/"))
                .is_err()
        );
        assert!(parse_idml_styles_xml(&format!("{valid_styles}garbage")).is_err());
        Ok(())
    }
}

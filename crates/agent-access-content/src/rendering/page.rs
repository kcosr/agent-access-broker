//! Current Confluence pages alone have this state. The same traversal either
//! presents the requested body or observes the visible source in plain text.
//! Only an inspection keeps properties and missing-label candidates.
use super::*;
use serde_json::json;

mod table;
pub(super) use table::{CellKind, PageTable};

const MAX_BLOCKS: usize = 32;
const MAX_ROWS: usize = 256;
const MAX_MENTIONS: usize = 512;
const MAX_ID: usize = 256;
const MAX_KEY: usize = 512;
const MAX_VALUE: usize = 16 * 1024;
const MAX_PROPERTIES: usize = 128 * 1024;
pub(super) const MAX_CANDIDATES: usize = 100;
const MISSING_USER: &str = "[user]";

/// The optional, operation-local observation of one authorized page source.
/// No caller-supplied directory IDs are accepted by this traversal.
pub struct ConfluencePageInspection {
    /// Eligible IDs in first missing-label order, up to the batch limit.
    pub candidates: Vec<String>,
    /// More eligible IDs were encountered than could be retained.
    pub candidates_limited: bool,
    /// Counted at hidden block boundaries, without inspecting descendants.
    pub hidden_count: usize,
    /// Coverage of visible properties: complete, partial or limited.
    pub status: &'static str,
    blocks: Vec<Block>,
}

impl ConfluencePageInspection {
    /// Materialize local properties with an empty map, or apply validated
    /// names at their original occurrences. None declines an oversized batch.
    pub fn property_blocks(&self, names: &BTreeMap<String, String>) -> Option<Vec<Value>> {
        let mut remaining = MAX_PROPERTIES - 2; // array brackets
        self.blocks
            .iter()
            .enumerate()
            .map(|(index, block)| {
                remaining = remaining.checked_sub(usize::from(index > 0))?;
                block.project(names, &mut remaining)
            })
            .collect()
    }
}

struct Block {
    id: Option<String>,
    orientation: &'static str,
    rows: Vec<(String, Cell)>,
}

impl Block {
    fn project(&self, names: &BTreeMap<String, String>, remaining: &mut usize) -> Option<Value> {
        let mut result = json!({"id":self.id, "orientation":self.orientation, "rows":[]});
        // Count each object with its arrays empty and each added element
        // separately. Bound expansion even for repeated long display names.
        charge_json(&result, remaining, false)?;
        let rows = result["rows"].as_array_mut()?;
        for (key, cell) in &self.rows {
            *remaining = remaining.checked_sub(usize::from(!rows.is_empty()))?;
            rows.push(cell.project(key, names, remaining)?);
        }
        Some(result)
    }
}

fn charge_json(value: &Value, remaining: &mut usize, comma: bool) -> Option<()> {
    let len = serde_json::to_vec(value).ok()?.len();
    *remaining = remaining.checked_sub(len + usize::from(comma))?;
    Some(())
}

struct Mention {
    id: Option<String>,
    label: Option<String>,
    // Source byte offset in this cell. A literal "[user]" has no occurrence.
    offset: usize,
}

#[derive(Clone, Copy, Default)]
struct CellFlags {
    pending_break: bool,
    html_space: bool,
    non_key: bool,
    limited: bool,
}

#[derive(Default)]
struct Cell {
    text: String,
    mentions: Vec<Mention>,
    flags: CellFlags,
}

impl Cell {
    fn append(&mut self, text: &str) {
        if text.is_empty() || self.flags.limited {
            return;
        }
        let newline = self.flags.pending_break && !self.text.is_empty();
        if text.len() > MAX_VALUE.saturating_sub(self.text.len() + usize::from(newline)) {
            self.flags.limited = true;
            return;
        }
        if newline {
            self.text.push('\n');
        }
        self.flags.pending_break = false;
        self.flags.html_space = false;
        self.text.push_str(text);
    }

    fn trim_html_space(&mut self) {
        if self.flags.html_space {
            self.text.pop();
            self.flags.html_space = false;
        }
    }

    fn mention(&mut self, id: Option<&str>, label: Option<&str>) {
        self.flags.non_key = true;
        if self.flags.limited || self.mentions.len() >= MAX_MENTIONS {
            self.flags.limited = true;
            return;
        }
        // Normalize the label once, before recording byte offsets. The
        // metadata and cell value must agree with the plain-text renderer.
        let label = if let Some(label) = label {
            let mut value = BoundedString::from_str("", MAX_VALUE as u64).expect("empty cell");
            if value.push_normalized(label).is_err() {
                self.flags.limited = true;
                return;
            }
            Some(value.into_string())
        } else {
            None
        };
        let display = label.as_deref().unwrap_or(MISSING_USER);
        self.append(display);
        if self.flags.limited {
            return;
        }
        self.mentions.push(Mention {
            id: id.map(str::to_owned),
            offset: self.text.len() - display.len(),
            label,
        });
    }

    fn project(
        &self,
        key: &str,
        names: &BTreeMap<String, String>,
        remaining: &mut usize,
    ) -> Option<Value> {
        let mut value = BoundedString::from_str("", MAX_VALUE as u64).ok()?;
        let mut occurrences = Vec::new();
        let mut cursor = 0;
        for mention in &self.mentions {
            let name = mention.id.as_ref().and_then(|id| names.get(id));
            if let Some(name) = name
                && mention.label.is_none()
            {
                value.push_str(&self.text[cursor..mention.offset]).ok()?;
                value.push_str("@").ok()?;
                value.push_str(name).ok()?;
                cursor = mention.offset + MISSING_USER.len();
            }
            let item = json!({"accountId":mention.id, "label":mention.label, "displayName":name});
            charge_json(&item, remaining, !occurrences.is_empty())?;
            occurrences.push(item);
        }
        value.push_str(&self.text[cursor..]).ok()?;
        let mut row = json!({"key":key, "value": value.into_string(), "mentions":[]});
        charge_json(&row, remaining, false)?;
        row["mentions"] = Value::Array(occurrences);
        Some(row)
    }
}

pub(super) fn hidden_flag(value: &str) -> Option<bool> {
    let value = value.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("false") {
        Some(false)
    } else if value.eq_ignore_ascii_case("true") {
        Some(true)
    } else {
        None
    }
}

// A slot is reserved on entry so that a nested macro is emitted after its
// parent even when the parent's table occurs later.
#[derive(Default)]
enum Slot {
    #[default]
    Empty,
    Limited,
    Ready(Block),
}

#[derive(Default, Clone, Copy)]
struct Ownership {
    tables: usize,
    inside: bool,
    opaque: usize,
    invalid: bool,
}

struct Details {
    slot: Option<usize>,
    id: Option<String>,
    ownership: Ownership,
    cell: Option<Cell>,
}

/// A failed *embedded* document can be rolled back without copying a page
/// or refunding any rendering work. Existing cell text only grows.
pub(super) struct Checkpoint {
    hidden_count: usize,
    slots: usize,
    depth: usize,
    owner: Option<Ownership>,
    cell: Option<(usize, usize, CellFlags)>,
    used: usize,
    candidates: usize,
    candidates_limited: bool,
}

pub(super) struct PageState<'a> {
    names: Option<&'a BTreeMap<String, String>>,
    used: Vec<&'a str>,
    valid_account: fn(&str) -> bool,
    details: Vec<Details>,
    slots: Vec<Slot>,
    inspection: ConfluencePageInspection,
}

impl<'a> PageState<'a> {
    pub(super) fn inspect(valid_account: fn(&str) -> bool) -> Self {
        Self {
            names: None,
            used: Vec::new(),
            valid_account,
            details: Vec::new(),
            slots: Vec::new(),
            inspection: ConfluencePageInspection {
                candidates: Vec::new(),
                candidates_limited: false,
                hidden_count: 0,
                status: "complete",
                blocks: Vec::new(),
            },
        }
    }

    pub(super) fn render(names: &'a BTreeMap<String, String>) -> Self {
        // Hints were validated by the provider before selection.
        Self {
            names: Some(names),
            ..Self::inspect(|_| true)
        }
    }

    pub(super) fn inspecting(&self) -> bool {
        self.names.is_none()
    }

    pub(super) fn finish(mut self) -> Result<ConfluencePageInspection, ContentRenderError> {
        if let Some(names) = self.names {
            if self.used.len() != names.len() {
                return Err(ContentRenderError::MalformedDocument);
            }
            return Ok(self.inspection);
        }
        let mut remaining = MAX_PROPERTIES - 2;
        let mut rows = 0;
        let mut mentions = 0;
        for slot in self.slots {
            let block = match slot {
                Slot::Empty => continue,
                Slot::Limited => {
                    self.inspection.status = "limited";
                    break;
                }
                Slot::Ready(block) => block,
            };
            rows += block.rows.len();
            mentions += block
                .rows
                .iter()
                .map(|(_, c)| c.mentions.len())
                .sum::<usize>();
            if rows > MAX_ROWS
                || mentions > MAX_MENTIONS
                || (!self.inspection.blocks.is_empty() && remaining == 0)
            {
                self.inspection.status = "limited";
                break;
            }
            remaining -= usize::from(!self.inspection.blocks.is_empty());
            if block.project(&BTreeMap::new(), &mut remaining).is_none() {
                self.inspection.status = "limited";
                break;
            }
            self.inspection.blocks.push(block);
        }
        Ok(self.inspection)
    }

    pub(super) fn checkpoint(&self) -> Checkpoint {
        let frame = self.details.last();
        Checkpoint {
            hidden_count: self.inspection.hidden_count,
            slots: self.slots.len(),
            depth: self.details.len(),
            owner: frame.map(|frame| frame.ownership),
            cell: frame
                .and_then(|frame| frame.cell.as_ref())
                .map(|cell| (cell.text.len(), cell.mentions.len(), cell.flags)),
            used: self.used.len(),
            candidates: self.inspection.candidates.len(),
            candidates_limited: self.inspection.candidates_limited,
        }
    }

    pub(super) fn rollback(&mut self, checkpoint: Checkpoint) {
        self.inspection.hidden_count = checkpoint.hidden_count;
        self.slots.truncate(checkpoint.slots);
        self.details.truncate(checkpoint.depth);
        self.used.truncate(checkpoint.used);
        self.inspection.candidates.truncate(checkpoint.candidates);
        self.inspection.candidates_limited = checkpoint.candidates_limited;
        if let (Some(frame), Some(owner)) = (self.details.last_mut(), checkpoint.owner) {
            if owner.tables == 0
                && let Some(slot) = frame.slot
            {
                self.slots[slot] = Slot::Empty;
            }
            frame.ownership = owner;
            if let Some((len, mentions, flags)) = checkpoint.cell {
                if let Some(cell) = &mut frame.cell {
                    cell.text.truncate(len);
                    cell.mentions.truncate(mentions);
                    cell.flags = flags;
                }
            } else {
                frame.cell = None;
            }
        }
        self.partial();
    }

    pub(super) fn hidden(&mut self) {
        self.inspection.hidden_count += 1;
    }

    pub(super) fn partial(&mut self) {
        self.inspection.status = "partial";
    }

    pub(super) fn start_details(&mut self, id: Option<&str>) {
        // An embedded macro owns its own table. Never combine its row data
        // with the surrounding cell's visible inline fragments.
        if self.in_cell() {
            self.unsupported();
        }
        let id = id.map(str::trim).filter(|id| !id.is_empty());
        let mut slot = None;
        if self.inspecting() && self.slots.len() <= MAX_BLOCKS {
            if self.slots.len() == MAX_BLOCKS || id.is_some_and(|s| s.len() > MAX_ID) {
                self.slots.push(Slot::Limited);
            } else {
                slot = Some(self.slots.len());
                self.slots.push(Slot::Empty);
            }
        }
        self.details.push(Details {
            slot,
            id: id.filter(|s| s.len() <= MAX_ID).map(str::to_owned),
            ownership: Ownership::default(),
            cell: None,
        });
    }

    pub(super) fn end_details(&mut self) -> bool {
        let frame = self.details.pop().expect("balanced details");
        if frame.ownership.tables != 1 || frame.ownership.invalid {
            self.partial();
            if let Some(slot) = frame.slot {
                self.slots[slot] = Slot::Empty;
            }
            return true;
        }
        false
    }

    pub(super) fn block_tables(&mut self) {
        if let Some(frame) = self.details.last_mut() {
            frame.ownership.opaque += 1;
        }
    }

    pub(super) fn allow_tables(&mut self) {
        if let Some(frame) = self.details.last_mut() {
            frame.ownership.opaque -= 1;
        }
    }

    fn cell(&mut self) -> Option<&mut Cell> {
        if !self.inspecting() {
            return None;
        }
        self.details.last_mut()?.cell.as_mut()
    }

    pub(super) fn in_cell(&self) -> bool {
        self.details
            .last()
            .is_some_and(|frame| frame.cell.is_some())
    }

    pub(super) fn text(&mut self, text: &str) {
        if let Some(cell) = self.cell() {
            cell.append(text);
        }
    }

    pub(super) fn html_text(&mut self, text: &str) {
        if let Some(cell) = self.cell() {
            let text = if cell.text.is_empty()
                || cell.flags.pending_break
                || cell.text.ends_with([' ', '\n'])
            {
                text.trim_start_matches(' ')
            } else {
                text
            };
            if !text.is_empty() {
                cell.append(text);
                cell.flags.html_space = !cell.flags.limited && text.ends_with(' ');
            }
        }
    }

    pub(super) fn line_break(&mut self) {
        if let Some(cell) = self.cell() {
            cell.trim_html_space();
            cell.flags.pending_break = true;
        }
    }

    pub(super) fn hard_break(&mut self) {
        if let Some(cell) = self.cell() {
            cell.trim_html_space();
            cell.append("\n");
        }
    }

    pub(super) fn non_key(&mut self) {
        if let Some(cell) = self.cell() {
            cell.flags.non_key = true;
        }
    }

    pub(super) fn unsupported(&mut self) {
        if self.cell().is_some() {
            self.partial();
            self.non_key();
            self.text("[unsupported content]");
        }
    }

    pub(super) fn mention(&mut self, id: Option<&str>, label: Option<&str>) -> Option<&'a str> {
        let id = id.filter(|id| (self.valid_account)(id));
        if let Some(cell) = self.cell() {
            cell.mention(id, label);
        }
        let id = id.filter(|_| label.is_none())?;
        if let Some(names) = self.names {
            let (key, name) = names.get_key_value(id)?;
            if !self.used.contains(&key.as_str()) {
                self.used.push(key);
            }
            return Some(name);
        }
        if !self.inspection.candidates_limited
            && !self.inspection.candidates.iter().any(|v| v == id)
        {
            if self.inspection.candidates.len() == MAX_CANDIDATES {
                self.inspection.candidates_limited = true;
            } else {
                self.inspection.candidates.push(id.to_owned());
            }
        }
        None
    }
}

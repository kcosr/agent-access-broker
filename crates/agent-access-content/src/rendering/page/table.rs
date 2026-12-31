//! Classification is confined to tables owned by a visible properties macro.
//! Presentation needs only header kinds, inspection additionally records cells.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::rendering) enum CellKind {
    Header,
    Data,
    Invalid,
}

#[derive(Default)]
pub(in crate::rendering) struct PageTable {
    kinds: Vec<Vec<CellKind>>,
    cells: Vec<Cell>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layout {
    Horizontal,
    Vertical,
    Titled,
    Ambiguous,
}

impl PageTable {
    pub(in crate::rendering) fn start_row(&mut self) {
        self.kinds.push(Vec::new());
    }

    pub(in crate::rendering) fn end_cell(&mut self, kind: CellKind, state: &mut PageState<'_>) {
        self.kinds.last_mut().expect("cell in row").push(kind);
        let frame = state.details.last_mut().expect("owned table");
        let mut cell = frame.cell.take().expect("cell started");
        cell.trim_html_space();
        if frame.slot.is_some() && frame.ownership.tables == 1 {
            self.cells.push(cell);
        }
    }

    fn layout(&self, width: usize) -> Layout {
        use CellKind::{Data, Header};
        let rows = &self.kinds;
        if width == 0 || rows.iter().any(|row| row.len() != width) {
            return Layout::Ambiguous;
        }
        let head = rows[0].iter().all(|c| *c == Header);
        if head && rows.len() == 2 && rows[1].iter().all(|c| *c == Data) {
            return Layout::Horizontal;
        }
        if width == 2 {
            let data = &rows[usize::from(head)..];
            if !data.is_empty()
                && (data.iter().all(|row| row.as_slice() == [Header, Data])
                    || data.iter().all(|row| row.as_slice() == [Data, Data]))
            {
                return if head {
                    Layout::Titled
                } else {
                    Layout::Vertical
                };
            }
        }
        Layout::Ambiguous
    }

    fn collect(self, layout: Layout, width: usize, id: Option<String>) -> (Slot, bool) {
        let horizontal = layout == Layout::Horizontal;
        let mut cells = self.cells;
        let mut rows = Vec::new();
        let mut partial = layout == Layout::Titled;
        let mut mentions = 0;
        let count = if horizontal { width } else { self.kinds.len() };
        for i in usize::from(layout == Layout::Titled)..count {
            let (key, value) = if horizontal {
                (i, i + width)
            } else {
                (2 * i, 2 * i + 1)
            };
            let key = &cells[key];
            if key.flags.limited || key.text.trim().len() > MAX_KEY {
                return (Slot::Limited, partial);
            }
            if key.flags.non_key || key.text.trim().is_empty() {
                partial = true;
                continue;
            }
            let key = key.text.trim().to_owned();
            let value = std::mem::take(&mut cells[value]);
            mentions += value.mentions.len();
            if value.flags.limited || rows.len() >= MAX_ROWS || mentions > MAX_MENTIONS {
                return (Slot::Limited, partial);
            }
            rows.push((key, value));
        }
        if rows.is_empty() {
            return (Slot::Empty, true);
        }
        (
            Slot::Ready(Block {
                id,
                orientation: if horizontal { "horizontal" } else { "vertical" },
                rows,
            }),
            partial,
        )
    }
}

impl PageState<'_> {
    pub(in crate::rendering) fn start_table(&mut self) -> Option<PageTable> {
        let frame = self.details.last_mut()?;
        if frame.ownership.inside {
            frame.ownership.invalid = true;
            return None;
        }
        if frame.ownership.opaque > 0 {
            return None;
        }
        frame.ownership.tables += 1;
        frame.ownership.inside = true;
        Some(PageTable::default())
    }

    pub(in crate::rendering) fn start_cell(&mut self) {
        self.details.last_mut().expect("owned table").cell = Some(Cell::default());
    }

    pub(in crate::rendering) fn end_table(
        &mut self,
        table: PageTable,
        rendered: BoundedString,
        format: OutputContentFormat,
        max_bytes: u64,
    ) -> Result<BoundedString, ContentRenderError> {
        let frame = self.details.last_mut().expect("owned table");
        frame.ownership.inside = false;
        let width = table.kinds.iter().map(Vec::len).max().unwrap_or_default();
        let layout = if frame.ownership.invalid || frame.ownership.tables > 1 {
            Layout::Ambiguous
        } else {
            table.layout(width)
        };
        if layout == Layout::Ambiguous {
            frame.ownership.invalid = true;
        } else if let Some(slot) = frame.slot {
            let (block, partial) = table.collect(layout, width, frame.id.clone());
            self.slots[slot] = block;
            if partial {
                self.partial();
            }
        }
        if format != OutputContentFormat::Markdown || width == 0 {
            return Ok(rendered);
        }
        // Rows already went through the renderer's bounded, pipe-escaping
        // writer. The first line is a heading only with explicit evidence.
        let mut output = BoundedString::from_str("", max_bytes)?;
        let body = match layout {
            Layout::Horizontal | Layout::Titled => {
                let (heading, body) = rendered
                    .as_str()
                    .split_once('\n')
                    .unwrap_or((rendered.as_str(), ""));
                output.push_str(heading)?;
                body
            }
            Layout::Vertical => {
                output.push_str("| Property | Value |")?;
                rendered.as_str()
            }
            Layout::Ambiguous => {
                output.push_str("|")?;
                for i in 1..=width {
                    output.push_str(&format!(" Column {i} |"))?;
                }
                rendered.as_str()
            }
        };
        output.push_str("\n|")?;
        for _ in 0..width {
            output.push_str(" --- |")?;
        }
        output.push_joined(body, "\n")?;
        Ok(output)
    }
}

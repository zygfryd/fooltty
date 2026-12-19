//! Grid coordinate types, search results, text selection (with anchor-span preservation
//! for backward word/line dragging), and plain URL detection.

/// Signed grid position (`Line(i32)`, `Column(usize)`), inclusive on both ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridPos {
    pub line: i32,
    pub col: usize,
}

impl GridPos {
    pub const fn new(line: i32, col: usize) -> Self {
        Self { line, col }
    }
}

impl PartialOrd for GridPos {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GridPos {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.line.cmp(&other.line).then(self.col.cmp(&other.col))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchMatch {
    pub start: GridPos,
    pub end: GridPos,
}

impl SearchMatch {
    pub fn contains(&self, pos: GridPos) -> bool {
        pos >= self.start && pos <= self.end
    }
}

/// Search query parameters (Section 4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchOptions {
    pub query: String,
    pub regex: bool,
    pub match_case: bool,
}

/// Results of a full scrollback search.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResult {
    pub matches: Vec<SearchMatch>,
    pub error: Option<String>,
}

/// Selection kind (drag, double-click word, triple-click logical line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionKind {
    Simple,
    Word,
    Line,
}

/// Active mouse text selection across viewport + scrollback.
/// Stores `anchor_start..=anchor_end` (the initially clicked char/word/line span) separately
/// from `focus_start..=focus_end` so dragging left/up from a double- or triple-click never
/// loses the originally clicked word or line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSelection {
    pub anchor_start: GridPos,
    pub anchor_end: GridPos,
    pub focus_start: GridPos,
    pub focus_end: GridPos,
    pub kind: SelectionKind,
}

impl TextSelection {
    pub fn from_span(start: GridPos, end: GridPos, kind: SelectionKind) -> Self {
        Self {
            anchor_start: start,
            anchor_end: end,
            focus_start: start,
            focus_end: end,
            kind,
        }
    }

    pub fn ordered(self) -> (GridPos, GridPos) {
        let start = self.anchor_start.min(self.focus_start);
        let end = self.anchor_end.max(self.focus_end);
        (start, end)
    }

    pub fn contains(self, pos: GridPos) -> bool {
        let (a, b) = self.ordered();
        pos >= a && pos <= b
    }
}

pub(crate) fn find_url_at_byte(text: &str, target_byte: usize) -> Option<String> {
    static URL_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = URL_RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(?:https?|ftp|file|mailto)://[^\s<>"'`{}\[\]|\\^]+"#).unwrap()
    });
    for m in re.find_iter(text) {
        let mut raw = m.as_str();
        // Trim balanced trailing punctuation commonly found around URLs in prose/logs.
        while let Some(last) = raw.chars().last() {
            let trim = match last {
                '.' | ',' | ';' | ':' | '!' | '?' => true,
                ')' => raw.matches(')').count() > raw.matches('(').count(),
                _ => false,
            };
            if trim {
                raw = &raw[..raw.len() - last.len_utf8()];
            } else {
                break;
            }
        }
        let end = m.start() + raw.len();
        if target_byte >= m.start() && target_byte < end {
            return Some(raw.to_string());
        }
    }
    None
}

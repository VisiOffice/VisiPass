//! A single- or multi-line text field.
//!
//! Adapted from GPUI's `examples/input.rs` (Zed Industries, Apache-2.0):
//! themed, with a masked mode for secrets, multi-line editing for notes,
//! Ctrl shortcuts on Linux, and change/submit events.

use crate::theme::{Theme, alpha};
use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, GlobalElementId, KeyBinding,
    LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window, actions, div,
    fill, point, prelude::*, px, relative, size,
};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        Up,
        Down,
        WordLeft,
        WordRight,
        SelectLeft,
        SelectRight,
        SelectUp,
        SelectDown,
        SelectWordLeft,
        SelectWordRight,
        DeleteWordLeft,
        DeleteWordRight,
        SelectAll,
        Home,
        End,
        Paste,
        Cut,
        Copy,
        Submit,
        Cancel
    ]
);

const MASK: char = '•';

// Moving by word: Ctrl on Linux, Option on macOS, as each platform's own fields do.
#[cfg(target_os = "macos")]
const WORD_LEFT: &str = "alt-left";
#[cfg(target_os = "macos")]
const WORD_RIGHT: &str = "alt-right";
#[cfg(target_os = "macos")]
const SELECT_WORD_LEFT: &str = "alt-shift-left";
#[cfg(target_os = "macos")]
const SELECT_WORD_RIGHT: &str = "alt-shift-right";
#[cfg(target_os = "macos")]
const DELETE_WORD_LEFT: &str = "alt-backspace";
#[cfg(target_os = "macos")]
const DELETE_WORD_RIGHT: &str = "alt-delete";
#[cfg(not(target_os = "macos"))]
const WORD_LEFT: &str = "ctrl-left";
#[cfg(not(target_os = "macos"))]
const WORD_RIGHT: &str = "ctrl-right";
#[cfg(not(target_os = "macos"))]
const SELECT_WORD_LEFT: &str = "ctrl-shift-left";
#[cfg(not(target_os = "macos"))]
const SELECT_WORD_RIGHT: &str = "ctrl-shift-right";
#[cfg(not(target_os = "macos"))]
const DELETE_WORD_LEFT: &str = "ctrl-backspace";
#[cfg(not(target_os = "macos"))]
const DELETE_WORD_RIGHT: &str = "ctrl-delete";

/// Registers the field's key bindings. Call once at startup.
pub fn bind_keys(cx: &mut App) {
    let context = Some("TextInput");
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, context),
        KeyBinding::new("delete", Delete, context),
        KeyBinding::new("left", Left, context),
        KeyBinding::new("right", Right, context),
        KeyBinding::new("up", Up, context),
        KeyBinding::new("down", Down, context),
        KeyBinding::new("shift-left", SelectLeft, context),
        KeyBinding::new("shift-right", SelectRight, context),
        KeyBinding::new("shift-up", SelectUp, context),
        KeyBinding::new("shift-down", SelectDown, context),
        KeyBinding::new(WORD_LEFT, WordLeft, context),
        KeyBinding::new(WORD_RIGHT, WordRight, context),
        KeyBinding::new(SELECT_WORD_LEFT, SelectWordLeft, context),
        KeyBinding::new(SELECT_WORD_RIGHT, SelectWordRight, context),
        KeyBinding::new(DELETE_WORD_LEFT, DeleteWordLeft, context),
        KeyBinding::new(DELETE_WORD_RIGHT, DeleteWordRight, context),
        KeyBinding::new("secondary-a", SelectAll, context),
        KeyBinding::new("secondary-v", Paste, context),
        KeyBinding::new("secondary-c", Copy, context),
        KeyBinding::new("secondary-x", Cut, context),
        KeyBinding::new("home", Home, context),
        KeyBinding::new("end", End, context),
        KeyBinding::new("enter", Submit, context),
        KeyBinding::new("escape", Cancel, context),
    ]);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputEvent {
    Changed,
    Submit,
    Cancel,
}

pub struct TextInput {
    focus_handle: FocusHandle,
    content: String,
    placeholder: SharedString,
    masked: bool,
    multiline: bool,
    min_lines: usize,
    theme: Theme,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_lines: Vec<(Range<usize>, ShapedLine)>,
    last_line_height: Pixels,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
}

impl EventEmitter<InputEvent> for TextInput {}

impl TextInput {
    pub fn new(theme: Theme, placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle().tab_stop(true),
            content: String::new(),
            placeholder: placeholder.into(),
            masked: false,
            multiline: false,
            min_lines: 1,
            theme,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_lines: Vec::new(),
            last_line_height: px(0.),
            last_bounds: None,
            is_selecting: false,
        }
    }

    pub fn text(&self) -> &str {
        &self.content
    }

    pub fn set_text(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.content = text.into();
        let end = self.content.len();
        self.selected_range = end..end;
        self.marked_range = None;
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    pub fn masked(&self) -> bool {
        self.masked
    }

    pub fn set_masked(&mut self, masked: bool, cx: &mut Context<Self>) {
        self.masked = masked;
        cx.notify();
    }

    pub fn set_multiline(&mut self, multiline: bool, cx: &mut Context<Self>) {
        self.multiline = multiline;
        self.min_lines = if multiline { 4 } else { 1 };
        cx.notify();
    }

    /// The text as drawn: bullets when masked, keeping line breaks in place.
    fn shown(&self) -> String {
        if self.masked {
            self.content
                .chars()
                .map(|c| if c == '\n' { '\n' } else { MASK })
                .collect()
        } else {
            self.content.clone()
        }
    }

    /// Maps a byte offset in the content to the same position in the shown text.
    fn shown_offset(&self, offset: usize) -> usize {
        if !self.masked {
            return offset;
        }
        self.content[..offset]
            .chars()
            .map(|c| if c == '\n' { 1 } else { MASK.len_utf8() })
            .sum()
    }

    fn content_offset(&self, shown: usize) -> usize {
        if !self.masked {
            return shown;
        }
        let mut seen = 0;
        for (idx, c) in self.content.char_indices() {
            if seen >= shown {
                return idx;
            }
            seen += if c == '\n' { 1 } else { MASK.len_utf8() };
        }
        self.content.len()
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx)
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx)
        }
    }

    fn word_left(&mut self, _: &WordLeft, _: &mut Window, cx: &mut Context<Self>) {
        let from = if self.selected_range.is_empty() {
            self.cursor_offset()
        } else {
            self.selected_range.start
        };
        self.move_to(self.previous_word(from), cx);
    }

    fn word_right(&mut self, _: &WordRight, _: &mut Window, cx: &mut Context<Self>) {
        let from = if self.selected_range.is_empty() {
            self.cursor_offset()
        } else {
            self.selected_range.end
        };
        self.move_to(self.next_word(from), cx);
    }

    fn select_word_left(&mut self, _: &SelectWordLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_word(self.cursor_offset()), cx);
    }

    fn select_word_right(&mut self, _: &SelectWordRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_word(self.cursor_offset()), cx);
    }

    fn delete_word_left(
        &mut self,
        _: &DeleteWordLeft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            let to = self.previous_word(self.cursor_offset());
            if to == self.cursor_offset() {
                return;
            }
            self.select_to(to, cx);
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete_word_right(
        &mut self,
        _: &DeleteWordRight,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            let to = self.next_word(self.cursor_offset());
            if to == self.cursor_offset() {
                return;
            }
            self.select_to(to, cx);
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx)
    }

    fn up(&mut self, _: &Up, _: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            cx.propagate();
            return;
        }
        let from = if self.selected_range.is_empty() {
            self.cursor_offset()
        } else {
            self.selected_range.start
        };
        self.move_to(move_vertical(&self.content, from, -1), cx);
    }

    fn down(&mut self, _: &Down, _: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            cx.propagate();
            return;
        }
        let from = if self.selected_range.is_empty() {
            self.cursor_offset()
        } else {
            self.selected_range.end
        };
        self.move_to(move_vertical(&self.content, from, 1), cx);
    }

    fn select_up(&mut self, _: &SelectUp, _: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            cx.propagate();
            return;
        }
        self.select_to(move_vertical(&self.content, self.cursor_offset(), -1), cx);
    }

    fn select_down(&mut self, _: &SelectDown, _: &mut Window, cx: &mut Context<Self>) {
        if !self.multiline {
            cx.propagate();
            return;
        }
        self.select_to(move_vertical(&self.content, self.cursor_offset(), 1), cx);
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        let to = if self.multiline {
            line_start(&self.content, self.cursor_offset())
        } else {
            0
        };
        self.move_to(to, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        let to = if self.multiline {
            line_end(&self.content, self.cursor_offset())
        } else {
            self.content.len()
        };
        self.move_to(to, cx);
    }

    fn submit(&mut self, _: &Submit, window: &mut Window, cx: &mut Context<Self>) {
        if self.multiline {
            self.replace_text_in_range(None, "\n", window, cx);
        } else {
            cx.emit(InputEvent::Submit);
        }
    }

    fn cancel(&mut self, _: &Cancel, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Cancel);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                return;
            }
            self.select_to(prev, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                return;
            }
            self.select_to(next, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.focus(&self.focus_handle, cx);
        let at = self.index_for_mouse_position(event.position);
        if event.click_count >= 3 || (event.click_count == 2 && self.masked) {
            // A masked field is one word: say nothing about where its spaces are.
            self.selection_reversed = false;
            self.move_to(0, cx);
            self.select_to(self.content.len(), cx);
            return;
        }
        if event.click_count == 2 {
            let (start, end) = word_at(&self.content, at);
            self.selection_reversed = false;
            self.move_to(start, cx);
            self.select_to(end, cx);
            return;
        }
        self.is_selecting = true;
        if event.modifiers.shift {
            self.select_to(at, cx);
        } else {
            self.move_to(at, cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let text = if self.multiline {
                text.replace("\r\n", "\n").replace('\r', "\n")
            } else {
                text.replace("\r\n", " ").replace(['\n', '\r'], " ")
            };
            self.replace_text_in_range(None, &text, window, cx);
        }
    }

    // A masked field never copies its secret out by selection; the app has an explicit Copy.
    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.masked && !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        } else {
            // Nothing selected: let the next binding for this key run (the app's
            // "copy username" uses Ctrl+C too).
            cx.propagate();
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.masked && !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx)
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let Some(bounds) = self.last_bounds.as_ref() else {
            return 0;
        };
        if self.last_lines.is_empty() {
            return 0;
        }
        if position.y < bounds.top() {
            return 0;
        }
        if position.y >= bounds.bottom() {
            return self.content.len();
        }
        let row = if self.multiline && self.last_line_height > px(0.) {
            ((position.y - bounds.top()) / self.last_line_height)
                .floor()
                .max(0.) as usize
        } else {
            0
        };
        let Some((range, line)) = self.last_lines.get(row) else {
            return self.content.len();
        };
        let local = line.closest_index_for_x(position.x - bounds.left());
        self.content_offset(range.start + local)
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.notify()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    /// The start of the word before `offset`. A masked field is one word, so
    /// moving through it says nothing about where the secret has spaces.
    fn previous_word(&self, offset: usize) -> usize {
        if self.masked {
            return 0;
        }
        previous_word(&self.content, offset)
    }

    /// The end of the word after `offset`.
    fn next_word(&self, offset: usize) -> usize {
        if self.masked {
            return self.content.len();
        }
        next_word(&self.content, offset)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        // Input methods never get to read a masked secret back.
        Some(if self.masked {
            String::new()
        } else {
            self.content[range].to_string()
        })
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content =
            self.content[0..range.start].to_owned() + new_text + &self.content[range.end..];
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.marked_range.take();
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        self.content =
            self.content[0..range.start].to_owned() + new_text + &self.content[range.end..];
        self.marked_range =
            (!new_text.is_empty()).then(|| range.start..range.start + new_text.len());
        self.selected_range = new_selected_range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .map(|new_range| new_range.start + range.start..new_range.end + range.end)
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        if self.last_lines.is_empty() {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        let start = self.shown_offset(range.start);
        let end = self.shown_offset(range.end);
        let line_height = if self.last_line_height > px(0.) {
            self.last_line_height
        } else {
            bounds.size.height
        };
        let (row, (line_range, line)) = self
            .last_lines
            .iter()
            .enumerate()
            .find(|(_, (r, _))| start >= r.start && start <= r.end)
            .or_else(|| {
                self.last_lines
                    .last()
                    .map(|l| (self.last_lines.len() - 1, l))
            })?;
        let top = bounds.top() + line_height * (row as f32);
        let x0 = line.x_for_index(start.saturating_sub(line_range.start));
        let x1 = line.x_for_index(end.min(line_range.end).saturating_sub(line_range.start));
        Some(Bounds::from_corners(
            point(bounds.left() + x0, top),
            point(bounds.left() + x1, top + line_height),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let bounds = self.last_bounds?;
        let local_point = bounds.localize(&point)?;
        let row = if self.multiline && self.last_line_height > px(0.) {
            (local_point.y / self.last_line_height).floor().max(0.) as usize
        } else {
            0
        };
        let (range, line) = self.last_lines.get(row)?;
        let index = line.index_for_x(local_point.x)?;
        Some(self.offset_to_utf16(self.content_offset(range.start + index)))
    }
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    lines: Vec<(Range<usize>, ShapedLine)>,
    line_height: Pixels,
    cursor: Option<PaintQuad>,
    selections: Vec<PaintQuad>,
}

impl IntoElement for TextElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let input = self.input.read(cx);
        let rows = if input.multiline {
            line_ranges(&input.content).len().max(input.min_lines)
        } else {
            1
        };
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = (window.line_height() * (rows as f32)).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let theme = &input.theme;
        let selected = input.shown_offset(input.selected_range.start)
            ..input.shown_offset(input.selected_range.end);
        let cursor = input.shown_offset(input.cursor_offset());
        let style = window.text_style();
        let marked = input
            .marked_range
            .as_ref()
            .map(|r| input.shown_offset(r.start)..input.shown_offset(r.end));
        let line_height = window.line_height();
        let font_size = style.font_size.to_pixels(window.rem_size());

        let shown = input.shown();
        let raw_lines: Vec<(Range<usize>, SharedString, gpui::Hsla)> = if input.content.is_empty() {
            vec![(0..0, input.placeholder.clone(), theme.muted.into())]
        } else if input.multiline {
            line_ranges(&shown)
                .into_iter()
                .map(|r| (r.clone(), shown[r].to_string().into(), style.color))
                .collect()
        } else {
            vec![(0..shown.len(), shown.into(), style.color)]
        };

        let mut shaped = Vec::with_capacity(raw_lines.len());
        let mut selections = Vec::new();
        let mut cursor_quad = None;
        for (row, (range, text, color)) in raw_lines.into_iter().enumerate() {
            let run = TextRun {
                len: text.len(),
                font: style.font(),
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            };
            let runs = match marked
                .as_ref()
                .filter(|m| !input.content.is_empty() && m.start < range.end && m.end > range.start)
            {
                Some(m) => {
                    let s = m.start.max(range.start) - range.start;
                    let e = m.end.min(range.end) - range.start;
                    vec![
                        TextRun {
                            len: s,
                            ..run.clone()
                        },
                        TextRun {
                            len: e - s,
                            underline: Some(UnderlineStyle {
                                color: Some(run.color),
                                thickness: px(1.0),
                                wavy: false,
                            }),
                            ..run.clone()
                        },
                        TextRun {
                            len: text.len() - e,
                            ..run
                        },
                    ]
                    .into_iter()
                    .filter(|run| run.len > 0)
                    .collect()
                }
                None => vec![run],
            };
            let line = window
                .text_system()
                .shape_line(text, font_size, &runs, None);
            let y_top = bounds.top() + line_height * (row as f32);
            let y_bottom = y_top + line_height;
            if selected.is_empty() {
                if cursor_quad.is_none() && cursor >= range.start && cursor <= range.end {
                    let x = if input.content.is_empty() {
                        px(0.)
                    } else {
                        line.x_for_index(cursor - range.start)
                    };
                    cursor_quad = Some(fill(
                        Bounds::new(point(bounds.left() + x, y_top), size(px(2.), line_height)),
                        theme.accent,
                    ));
                }
            } else if selected.start <= range.end && selected.end >= range.start {
                let s = selected.start.clamp(range.start, range.end) - range.start;
                let e = selected.end.clamp(range.start, range.end) - range.start;
                let x0 = line.x_for_index(s);
                let mut x1 = line.x_for_index(e);
                if selected.end > range.end {
                    x1 += px(6.);
                }
                if x1 > x0 {
                    selections.push(fill(
                        Bounds::from_corners(
                            point(bounds.left() + x0, y_top),
                            point(bounds.left() + x1, y_bottom),
                        ),
                        alpha(theme.accent, 0.35),
                    ));
                }
            }
            shaped.push((range, line));
        }

        PrepaintState {
            lines: shaped,
            line_height,
            cursor: cursor_quad,
            selections,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        for selection in prepaint.selections.drain(..) {
            window.paint_quad(selection);
        }
        let line_height = prepaint.line_height;
        let lines = std::mem::take(&mut prepaint.lines);
        for (row, (_, line)) in lines.iter().enumerate() {
            let origin = point(bounds.left(), bounds.top() + line_height * (row as f32));
            let _ = line.paint(origin, line_height, gpui::TextAlign::Left, None, window, cx);
        }
        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }
        self.input.update(cx, |input, _cx| {
            input.last_lines = lines;
            input.last_line_height = line_height;
            input.last_bounds = Some(bounds);
        });
    }
}

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = &self.theme;
        let focused = self.focus_handle.is_focused(window);
        div()
            .flex()
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::up))
            .on_action(cx.listener(Self::down))
            .on_action(cx.listener(Self::word_left))
            .on_action(cx.listener(Self::word_right))
            .on_action(cx.listener(Self::select_word_left))
            .on_action(cx.listener(Self::select_word_right))
            .on_action(cx.listener(Self::delete_word_left))
            .on_action(cx.listener(Self::delete_word_right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_up))
            .on_action(cx.listener(Self::select_down))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_action(cx.listener(Self::cancel))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            // Clip text (and a long placeholder) to the box.
            .overflow_hidden()
            .px(px(8.))
            .py(px(5.))
            .rounded(px(t.radius))
            .bg(t.well)
            .border_1()
            .border_color(if focused {
                t.accent
            } else {
                alpha(t.foreground, 0.15)
            })
            .text_color(t.foreground)
            .child(TextElement { input: cx.entity() })
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

/// The word, or the run of spaces and punctuation, under `offset`, as a
/// double-click selects it.
fn word_at(text: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(text.len());
    let kind = text[offset..]
        .chars()
        .next()
        .or_else(|| text[..offset].chars().next_back())
        .map(word_char);
    let Some(kind) = kind else {
        return (0, 0);
    };
    let start = text[..offset]
        .char_indices()
        .rev()
        .take_while(|(_, c)| word_char(*c) == kind)
        .last()
        .map_or(offset, |(i, _)| i);
    let end = text[offset..]
        .char_indices()
        .find(|(_, c)| word_char(*c) != kind)
        .map_or(text.len(), |(i, _)| offset + i);
    (start, end)
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// From `offset`, back over anything that is not a word, then back over the
/// word: "example.com|" goes to "example.|com". Dots, @ and slashes end a word,
/// so moving through a URL or an address stops at each part.
fn previous_word(text: &str, offset: usize) -> usize {
    let mut chars = text[..offset].char_indices().rev().peekable();
    while chars.next_if(|(_, c)| !word_char(*c)).is_some() {}
    let mut start = chars.peek().map_or(0, |(i, c)| i + c.len_utf8());
    while let Some((i, _)) = chars.next_if(|(_, c)| word_char(*c)) {
        start = i;
    }
    start
}

/// From `offset`, forward over anything that is not a word, then over the word.
fn next_word(text: &str, offset: usize) -> usize {
    let mut chars = text[offset..].char_indices().peekable();
    while chars.next_if(|(_, c)| !word_char(*c)).is_some() {}
    while chars.next_if(|(_, c)| word_char(*c)).is_some() {}
    chars.peek().map_or(text.len(), |(i, _)| offset + i)
}

/// Byte ranges of each `\n`-separated line in `text`, excluding the `\n`.
/// Always returns at least one range (even for empty text or a trailing `\n`).
fn line_ranges(text: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for (idx, ch) in text.char_indices() {
        if ch == '\n' {
            ranges.push(start..idx);
            start = idx + 1;
        }
    }
    ranges.push(start..text.len());
    ranges
}

fn line_start(text: &str, offset: usize) -> usize {
    let offset = offset.min(text.len());
    text[..offset].rfind('\n').map_or(0, |i| i + 1)
}

fn line_end(text: &str, offset: usize) -> usize {
    let offset = offset.min(text.len());
    text[offset..].find('\n').map_or(text.len(), |i| offset + i)
}

/// Moves `offset` up (`delta < 0`) or down (`delta > 0`) by `delta` lines,
/// preserving the grapheme column clamped to the target line's length.
fn move_vertical(text: &str, offset: usize, delta: isize) -> usize {
    let ranges = line_ranges(text);
    let offset = offset.min(text.len());
    let row = ranges
        .iter()
        .position(|r| offset >= r.start && offset <= r.end)
        .unwrap_or(ranges.len() - 1);
    let target = row as isize + delta;
    if target < 0 {
        return 0;
    }
    let target = target as usize;
    if target >= ranges.len() {
        return text.len();
    }
    let col = text[ranges[row].start..offset].graphemes(true).count();
    let dest = &ranges[target];
    text[dest.clone()]
        .grapheme_indices(true)
        .nth(col)
        .map_or(dest.end, |(i, _)| dest.start + i)
}

#[cfg(test)]
mod tests {
    use super::{
        line_end, line_ranges, line_start, move_vertical, next_word, previous_word, word_at,
    };

    #[test]
    fn double_click_takes_the_word_under_it() {
        let text = "api.example.com  my user";
        assert_eq!(word_at(text, 6), (4, 11));
        assert_eq!(word_at(text, 4), (4, 11));
        assert_eq!(word_at(text, 15), (15, 17));
        assert_eq!(word_at(text, 24), (20, 24));
        assert_eq!(word_at("", 0), (0, 0));
    }

    #[test]
    fn words_skip_spaces_and_punctuation() {
        let text = "api.example.com  my user";
        // api . example . com    my   user
        // 0   3 4       11 12 15 17 19 20
        assert_eq!(previous_word(text, text.len()), 20);
        assert_eq!(previous_word(text, 20), 17);
        assert_eq!(previous_word(text, 17), 12);
        assert_eq!(previous_word(text, 3), 0);
        assert_eq!(previous_word(text, 0), 0);
        assert_eq!(next_word(text, 0), 3);
        assert_eq!(next_word(text, 3), 11);
        assert_eq!(next_word(text, 15), 19);
        assert_eq!(next_word(text, 24), 24);
        assert_eq!(previous_word("  ", 2), 0);
        assert_eq!(next_word("é ü", 0), 2);
    }

    #[test]
    fn multiline_line_ranges_and_navigation() {
        assert_eq!(line_ranges(""), vec![0..0]);
        assert_eq!(line_ranges("a\nb\n"), vec![0..1, 2..3, 4..4]);

        let text = "first line\nhi\nthird line";
        // line 0: 0..10 ("first line")
        // line 1: 11..13 ("hi")
        // line 2: 14..24 ("third line")
        assert_eq!(line_start(text, 12), 11);
        assert_eq!(line_end(text, 12), 13);
        // Down from column 5 ("first| line") clamps to end of "hi" (13).
        assert_eq!(move_vertical(text, 5, 1), 13);
        // Down from "hi" col 2 lands at col 2 of "third line" ("th|ird line" = 16).
        assert_eq!(move_vertical(text, 13, 1), 16);
        // Up from line 0 goes to start (0); down from last line goes to end (24).
        assert_eq!(move_vertical(text, 5, -1), 0);
        assert_eq!(move_vertical(text, 16, 1), text.len());
    }
}

from __future__ import annotations

import json
import queue
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import markdown2
from bs4 import BeautifulSoup, Tag
from bs4.element import NavigableString
from tap import Tap

from surf.modules.fpm.method_ids.cache import MethodIdCache
from surf.utils.typing import MethodID

# --- Types ---
RecordTuple = Tuple[str, str, str, List[MethodID], str, int]


# --- Configuration ---
THEME_CONFIG: Dict[str, Any] = {
    "fonts": {"body": "Segoe UI", "code": "Cascadia Code", "ui": "Arial"},
    "font_sizes": {"min": 6, "max": 24, "default": 10},
    "table_max_col_width": 60,
    "brightness_factor": {
        "inline": {
            "light": 0.90,
            "dark": 2.0,
        },
        "block": {
            "light": 0.95,
            "dark": 1.3,
        },
    },
}


# --- Model ---
class RecordModel:
    """Manages the application's data and state, independent of the UI."""

    def __init__(self, records: List[RecordTuple]) -> None:
        self.records: List[RecordTuple] = records
        self.current_index: int = 0
        self.validated_records: Set[int] = set()

    def get_record_data_for_view(self) -> Dict[str, Any]:
        """Returns all data needed to display the current record."""
        record_id, package_name, language, method_ids, description, attempts = self.records[self.current_index]
        return {
            "record_id": record_id,
            "package_name": package_name,
            "language": language,
            "method_ids": method_ids,
            "description": record_id + "\n\n" + description,
            "progress_text": f"Record {self.current_index + 1} of {len(self.records)}",
            "is_validated": self.current_index in self.validated_records,
        }

    def next_record(self) -> None:
        self.current_index = (self.current_index + 1) % len(self.records)

    def previous_record(self) -> None:
        self.current_index = (self.current_index - 1 + len(self.records)) % len(self.records)

    def update_current_record_methods(self, method_ids: List[MethodID]) -> None:
        """Updates the method IDs for the current record."""
        record_id, package_name, language, _, description, attempts = self.records[self.current_index]
        self.records[self.current_index] = (record_id, package_name, language, method_ids, description, attempts)

    def toggle_validation(self) -> bool:
        """Toggles validation state and returns the new state."""
        if self.current_index in self.validated_records:
            self.validated_records.remove(self.current_index)
            return False
        else:
            self.validated_records.add(self.current_index)
            return True


# --- Custom Widgets ---
class MethodIdFrame(ttk.LabelFrame):
    """A self-contained widget for editing a single MethodID."""

    def __init__(self, parent: tk.Widget, **kwargs: Any) -> None:
        super().__init__(parent, padding=5, **kwargs)
        self.vars: Dict[str, tk.StringVar] = {
            "module_name": tk.StringVar(),
            "class_name": tk.StringVar(),
            "method_name": tk.StringVar(),
        }
        self.remove_button: ttk.Button
        self._create_widgets()

    def _create_widgets(self) -> None:
        ttk.Label(self, text="Module Name:").pack(anchor=tk.W, pady=(0, 2))
        ttk.Entry(self, textvariable=self.vars["module_name"]).pack(fill=tk.X, pady=(0, 5))
        ttk.Label(self, text="Class Name:").pack(anchor=tk.W, pady=(0, 2))
        ttk.Entry(self, textvariable=self.vars["class_name"]).pack(fill=tk.X, pady=(0, 5))
        ttk.Label(self, text="Method Name:").pack(anchor=tk.W, pady=(0, 2))
        ttk.Entry(self, textvariable=self.vars["method_name"]).pack(fill=tk.X, pady=(0, 5))
        self.remove_button = ttk.Button(self, text="Remove Method")
        self.remove_button.pack(anchor=tk.E, pady=(5, 0))

    def set_remove_command(self, command: Callable[[], None]) -> None:
        self.remove_button.config(command=command)

    def get(self) -> MethodID:
        """Returns the current data as a MethodID dictionary."""
        return {
            "module_name": self.vars["module_name"].get().strip() or None,
            "class_name": self.vars["class_name"].get().strip() or None,
            "method_name": self.vars["method_name"].get().strip() or None,
        }

    def set(self, method_id: MethodID) -> None:
        self.vars["module_name"].set(method_id.get("module_name", "") or "")
        self.vars["class_name"].set(method_id.get("class_name", "") or "")
        self.vars["method_name"].set(method_id.get("method_name", "") or "")


# --- View ---
class EditorView:
    """Manages the Tkinter UI widgets and layout."""

    def __init__(self, root: tk.Tk) -> None:
        self.root: tk.Tk = root
        self.controller: Optional[EditorController] = None
        self.method_frames: List[MethodIdFrame] = []
        self.is_dark_mode: bool = False
        self.current_font_size: int = THEME_CONFIG["font_sizes"]["default"]

        # Widget instance variables
        self.zoom_out_button: ttk.Button
        self.zoom_in_button: ttk.Button
        self.theme_button: ttk.Button
        self.description_text: tk.Text
        self.progress_label: ttk.Label
        self.id_label: ttk.Label
        self.package_label: ttk.Label
        self.language_label: ttk.Label
        self.validation_label: ttk.Label
        self.canvas: tk.Canvas
        self.scrollbar: ttk.Scrollbar
        self.methods_frame: ttk.Frame
        self.add_method_button: ttk.Button
        self.prev_button: ttk.Button
        self.next_button: ttk.Button
        self.validate_button: ttk.Button
        self.finish_button: ttk.Button

        self.root.title("Method ID Editor")
        self.root.geometry("1200x700")

        self._setup_gui()
        self.root.after(100, lambda: self.controller.start() if self.controller else None)

    def set_controller(self, controller: EditorController) -> None:
        self.controller = controller

    def _setup_gui(self) -> None:
        main_pane = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        self._create_left_pane(main_pane)
        self._create_right_pane(main_pane)

        try:
            import sv_ttk

            sv_ttk.set_theme("light")
        except ImportError:
            print("Warning: sv_ttk not found. Theming will be basic.")

        self.update_text_formatting()
        self.root.bind("<Return>", lambda e: self.controller.toggle_validation() if self.controller else None)

    def _create_left_pane(self, parent: ttk.PanedWindow) -> None:
        left_frame = ttk.LabelFrame(parent, text="Description", padding=10)
        parent.add(left_frame, weight=2)
        controls_frame = ttk.Frame(left_frame)
        controls_frame.pack(anchor=tk.NE, pady=(0, 5))
        self.zoom_out_button = ttk.Button(
            controls_frame, text="−", width=3, command=lambda: self.controller.zoom(-1) if self.controller else None
        )
        self.zoom_out_button.pack(side=tk.LEFT, padx=(0, 2))
        self.zoom_in_button = ttk.Button(
            controls_frame, text="+", width=3, command=lambda: self.controller.zoom(1) if self.controller else None
        )
        self.zoom_in_button.pack(side=tk.LEFT, padx=(2, 2))
        self.theme_button = ttk.Button(
            controls_frame,
            text="🌙",
            width=3,
            command=lambda: self.controller.toggle_theme() if self.controller else None,
        )
        self.theme_button.pack(side=tk.LEFT, padx=(2, 0))
        text_frame = ttk.Frame(left_frame)
        text_frame.pack(fill=tk.BOTH, expand=True)
        self.description_text = tk.Text(
            text_frame,
            wrap=tk.WORD,
            state=tk.DISABLED,
            font=(THEME_CONFIG["fonts"]["body"], self.current_font_size),
            relief="flat",
            borderwidth=0,
            padx=10,
            pady=10,
        )
        desc_scrollbar = ttk.Scrollbar(text_frame, orient=tk.VERTICAL, command=self.description_text.yview)
        self.description_text.configure(yscrollcommand=desc_scrollbar.set)
        self.description_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        desc_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

    def _create_right_pane(self, parent: ttk.PanedWindow) -> None:
        right_frame = ttk.LabelFrame(parent, text="Method ID Editor", padding=10)
        parent.add(right_frame, weight=1)

        progress_frame = ttk.Frame(right_frame)
        progress_frame.pack(anchor=tk.W, fill=tk.X, pady=(0, 10))
        self.progress_label = ttk.Label(progress_frame, text="", font=(THEME_CONFIG["fonts"]["ui"], 10, "bold"))
        self.progress_label.pack(anchor=tk.W)
        self.id_label = ttk.Label(progress_frame, text="", font=(THEME_CONFIG["fonts"]["ui"], 9), wraplength=300)
        self.id_label.pack(anchor=tk.W, pady=(2, 0), fill=tk.X, expand=True)
        self.package_label = ttk.Label(progress_frame, text="", font=(THEME_CONFIG["fonts"]["ui"], 9), wraplength=300)
        self.package_label.pack(anchor=tk.W, pady=(2, 0), fill=tk.X, expand=True)
        self.language_label = ttk.Label(progress_frame, text="", font=(THEME_CONFIG["fonts"]["ui"], 9))
        self.language_label.pack(anchor=tk.W, pady=(2, 0))
        self.validation_label = ttk.Label(progress_frame, text="", font=(THEME_CONFIG["fonts"]["ui"], 9))
        self.validation_label.pack(anchor=tk.W, pady=(2, 0))

        methods_container = ttk.Frame(right_frame)
        methods_container.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        self.canvas = tk.Canvas(methods_container, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(methods_container, orient="vertical", command=self.canvas.yview)
        self.methods_frame = ttk.Frame(self.canvas)
        canvas_window = self.canvas.create_window((0, 0), window=self.methods_frame, anchor="nw")
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        def configure_scroll_region(event: tk.Event[Any]) -> None:
            if self.canvas.winfo_width() > 1:
                self.canvas.itemconfig(canvas_window, width=self.canvas.winfo_width())
            self.canvas.configure(scrollregion=self.canvas.bbox("all"))
            self.root.after(10, self._update_scrollbar_visibility)

        self.methods_frame.bind("<Configure>", configure_scroll_region)
        self.canvas.bind("<Configure>", configure_scroll_region)
        self.canvas.bind("<Enter>", self._on_canvas_enter)
        self.canvas.bind("<Leave>", self._on_canvas_leave)

        def on_right_pane_configure(event: tk.Event[Any]) -> None:
            wraplength = event.width - 20
            if wraplength > 0:
                self.id_label.config(wraplength=wraplength)
                self.package_label.config(wraplength=wraplength)

        right_frame.bind("<Configure>", on_right_pane_configure)

        bottom_frame = ttk.Frame(right_frame)
        bottom_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))
        self.add_method_button = ttk.Button(
            bottom_frame, text="+ Add Method", command=lambda: self.controller.add_method() if self.controller else None
        )
        self.add_method_button.pack(fill=tk.X, pady=(0, 5))
        nav_frame = ttk.Frame(bottom_frame)
        nav_frame.pack(fill=tk.X, pady=(5, 0))
        nav_frame.columnconfigure(0, weight=1)
        nav_frame.columnconfigure(1, weight=1)
        self.prev_button = ttk.Button(
            nav_frame, text="← Previous", command=lambda: self.controller.previous_record() if self.controller else None
        )
        self.prev_button.grid(row=0, column=0, sticky="ew", padx=(0, 2))
        self.next_button = ttk.Button(
            nav_frame, text="Next →", command=lambda: self.controller.next_record() if self.controller else None
        )
        self.next_button.grid(row=0, column=1, sticky="ew", padx=(2, 0))
        self.validate_button = ttk.Button(
            bottom_frame,
            text="",
            command=lambda: self.controller.toggle_validation() if self.controller else None,
            style="Accent.TButton",
        )
        self.validate_button.pack(fill=tk.X, pady=(10, 0))
        self.finish_button = ttk.Button(
            bottom_frame,
            text="Finish All Records",
            command=lambda: self.controller.finish() if self.controller else None,
        )
        self.finish_button.pack(fill=tk.X, pady=(5, 0))

    def _on_mousewheel(self, event: tk.Event[Any]) -> None:
        if self.scrollbar.winfo_manager():
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _on_canvas_enter(self, event: tk.Event[Any]) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

    def _on_canvas_leave(self, event: tk.Event[Any]) -> None:
        self.canvas.unbind_all("<MouseWheel>")

    def _update_scrollbar_visibility(self) -> None:
        self.root.update_idletasks()
        content_height = self.methods_frame.winfo_reqheight()
        canvas_height = self.canvas.winfo_height()

        if content_height > canvas_height:
            if not self.scrollbar.winfo_manager():
                self.scrollbar.pack(side=tk.RIGHT, fill="y")
        else:
            if self.scrollbar.winfo_manager():
                self.scrollbar.pack_forget()
            self.canvas.yview_moveto(0)

    def display_record(self, data: Dict[str, Any]) -> None:
        self.progress_label.config(text=data["progress_text"])
        self.id_label.config(text=f"ID: {data['record_id']}")
        self.package_label.config(text=f"Package: {data['package_name']}")
        self.language_label.config(text=f"Language: {data['language']}")
        self.update_validation_display(data["is_validated"])
        self.render_markdown(data["description"])
        self._rebuild_method_frames(data["method_ids"])

    def _rebuild_method_frames(self, method_ids: List[MethodID]) -> None:
        for frame in self.method_frames:
            frame.destroy()
        self.method_frames.clear()
        if not method_ids:
            self.add_method_frame({"module_name": None, "class_name": None, "method_name": None})
        else:
            for method_id in method_ids:
                self.add_method_frame(method_id)
        self.root.after(10, self._update_scrollbar_visibility)

    def add_method_frame(self, method_id: MethodID) -> None:
        frame = MethodIdFrame(self.methods_frame)
        frame.set_remove_command(lambda: self.controller.remove_method(frame) if self.controller else None)
        frame.config(text=f"Method {len(self.method_frames) + 1}")
        frame.set(method_id)
        frame.pack(fill=tk.X, pady=(0, 10), padx=2)
        self.method_frames.append(frame)
        self.root.after(10, self._update_scrollbar_visibility)

    def remove_method_frame(self, frame_to_remove: MethodIdFrame) -> None:
        if len(self.method_frames) <= 1:
            messagebox.showwarning("Cannot Remove", "At least one method must remain.")
            return

        self.method_frames.remove(frame_to_remove)
        frame_to_remove.destroy()

        for i, frame in enumerate(self.method_frames):
            frame.config(text=f"Method {i + 1}")
        self.root.after(10, self._update_scrollbar_visibility)

    def update_validation_display(self, is_validated: bool) -> None:
        if is_validated:
            self.validation_label.config(text="✓ VALIDATED", foreground="green")
            self.validate_button.config(text="✗ Unvalidate Record")
        else:
            self.validation_label.config(text="⚠ NOT VALIDATED", foreground="orange")
            self.validate_button.config(text="✓ Validate Record")

    def render_markdown(self, markdown_text: str) -> None:
        self.description_text.config(state=tk.NORMAL)
        self.description_text.delete(1.0, tk.END)
        try:
            html = markdown2.markdown(markdown_text, extras=["fenced-code-blocks", "code-friendly", "tables"])
            soup = BeautifulSoup(html, "html.parser")
            self._parse_node(soup)
        except Exception as e:
            self.description_text.insert(tk.END, f"Error parsing markdown: {e}\n\n{markdown_text}")
        self.description_text.config(state=tk.DISABLED)

    def _parse_node(self, parent_node: Tag | NavigableString) -> None:
        if not isinstance(parent_node, Tag):
            self.description_text.insert(tk.END, str(parent_node))
            return

        for node in parent_node.children:
            if isinstance(node, NavigableString):
                self.description_text.insert(tk.END, str(node))
                continue
            if not isinstance(node, Tag):
                continue

            tag_name = node.name
            tags_to_apply = []
            if tag_name in ["h1", "h2", "h3"]:
                tags_to_apply.append(f"header{tag_name[-1]}")
            elif tag_name == "strong":
                tags_to_apply.append("bold")
            elif tag_name == "em":
                tags_to_apply.append("italic")
            elif tag_name == "code":
                tags_to_apply.append("code")
            elif tag_name == "pre":
                tags_to_apply.append("code_block")
            elif tag_name == "table":
                self._format_table(node)
                continue

            start_index = self.description_text.index(tk.INSERT)
            self._parse_node(node)
            end_index = self.description_text.index(tk.INSERT)
            for tag in tags_to_apply:
                self.description_text.tag_add(tag, start_index, end_index)
            if tag_name in ["h1", "h2", "h3", "p", "pre", "tr"]:
                self.description_text.insert(tk.END, "\n")

    def _format_table(self, table_node: Tag) -> None:
        rows = table_node.find_all("tr")
        max_width = THEME_CONFIG["table_max_col_width"]
        if not rows:
            return

        first_row = rows[0]
        if not isinstance(first_row, Tag):
            return
        header_cells = first_row.find_all(["th", "td"])
        num_columns = len(header_cells)
        col_widths: List[int] = [0] * num_columns
        table_data: List[List[str]] = []

        for row_node in rows:
            if not isinstance(row_node, Tag):
                continue
            cells = row_node.find_all(["th", "td"])
            row_data = []
            for c in cells:
                text = c.get_text(strip=True)
                if len(text) > max_width:
                    text = text[: max_width - 3] + "..."
                row_data.append(text)
            table_data.append(row_data)
            for i, cell_text in enumerate(row_data):
                if i < num_columns:
                    col_widths[i] = max(col_widths[i], len(cell_text))

        start_index = self.description_text.index(tk.INSERT)
        for i, row in enumerate(table_data):
            line = [cell.ljust(col_widths[j]) for j, cell in enumerate(row) if j < num_columns]
            self.description_text.insert(tk.END, " | ".join(line) + "\n")
            if i == 0 and table_node.find("th"):
                separator = ["-" * w for w in col_widths]
                self.description_text.insert(tk.END, "-|-".join(separator) + "\n")

        end_index = self.description_text.index(tk.INSERT)
        self.description_text.tag_add("code_block", start_index, end_index)

    def _adjust_color_brightness(self, hex_color: str, factor: float) -> str:
        """Lightens or darkens a hex color. factor > 1 lightens, factor < 1 darkens."""
        if not hex_color.startswith("#") or len(hex_color) != 7:
            return hex_color

        rgb = [int(hex_color[i : i + 2], 16) for i in (1, 3, 5)]  # noqa: E501, E203
        new_rgb = [min(255, max(0, int(c * factor))) for c in rgb]
        return f"#{new_rgb[0]:02x}{new_rgb[1]:02x}{new_rgb[2]:02x}"

    def update_text_formatting(self) -> None:
        """Applies theme and font styles to the description text tags dynamically."""
        style = ttk.Style()
        fonts = THEME_CONFIG["fonts"]

        bg_color = str(style.lookup("TFrame", "background") or ("#1c1c1c" if self.is_dark_mode else "#fafafa"))
        fg_color = str(style.lookup("TLabel", "foreground") or ("#ffffff" if self.is_dark_mode else "#000000"))
        header_color = "#57c8ff" if self.is_dark_mode else "#0560b6"

        # Dynamically compute code block background color
        code_bg = self._adjust_color_brightness(
            bg_color, THEME_CONFIG["brightness_factor"]["inline"]["dark" if self.is_dark_mode else "light"]
        )
        code_block_bg = self._adjust_color_brightness(
            bg_color, THEME_CONFIG["brightness_factor"]["block"]["dark" if self.is_dark_mode else "light"]
        )
        code_fg = fg_color

        self.description_text.config(bg=bg_color, fg=fg_color)
        self.description_text.tag_configure(
            "header1",
            font=(fonts["body"], int(self.current_font_size * 1.8), "bold"),
            foreground=header_color,
            spacing3=8,
        )
        self.description_text.tag_configure(
            "header2",
            font=(fonts["body"], int(self.current_font_size * 1.5), "bold"),
            foreground=header_color,
            spacing3=6,
        )
        self.description_text.tag_configure(
            "header3",
            font=(fonts["body"], int(self.current_font_size * 1.3), "bold"),
            foreground=header_color,
            spacing3=4,
        )
        self.description_text.tag_configure("bold", font=(fonts["body"], self.current_font_size, "bold"))
        self.description_text.tag_configure("italic", font=(fonts["body"], self.current_font_size, "italic"))
        self.description_text.tag_configure(
            "code", font=(fonts["code"], self.current_font_size), background=code_bg, foreground=code_fg
        )
        self.description_text.tag_configure(
            "code_block",
            font=(fonts["code"], self.current_font_size),
            background=code_block_bg,
            foreground=code_fg,
            lmargin1=20,
            lmargin2=20,
            rmargin=20,
            spacing1=4,
            spacing3=4,
        )


# --- Controller ---
class EditorController:
    def __init__(self, model: RecordModel, view: EditorView) -> None:
        self.model: RecordModel = model
        self.view: EditorView = view
        self.view.set_controller(self)
        self.result_queue: queue.Queue[List[RecordTuple]] = queue.Queue()

    def start(self) -> None:
        self._refresh_view()

    def _save_current_changes(self) -> None:
        method_ids = [frame.get() for frame in self.view.method_frames]
        self.model.update_current_record_methods(method_ids)

    def _refresh_view(self) -> None:
        self.view.display_record(self.model.get_record_data_for_view())

    def next_record(self) -> None:
        self._save_current_changes()
        self.model.next_record()
        self._refresh_view()

    def previous_record(self) -> None:
        self._save_current_changes()
        self.model.previous_record()
        self._refresh_view()

    def toggle_validation(self) -> None:
        self._save_current_changes()
        is_validated = self.model.toggle_validation()
        self.view.update_validation_display(is_validated)
        if is_validated:
            self.next_record()

    def add_method(self) -> None:
        self.view.add_method_frame({"module_name": None, "class_name": None, "method_name": None})

    def remove_method(self, frame_instance: MethodIdFrame) -> None:
        self.view.remove_method_frame(frame_instance)

    def toggle_theme(self) -> None:
        self.view.is_dark_mode = not self.view.is_dark_mode
        mode = "dark" if self.view.is_dark_mode else "light"
        icon = "☀️" if self.view.is_dark_mode else "🌙"
        try:
            import sv_ttk

            sv_ttk.set_theme(mode)
        except ImportError:
            pass  # sv_ttk not installed
        self.view.theme_button.config(text=icon)
        self.view.root.after(10, self._refresh_view_theme)

    def _refresh_view_theme(self) -> None:
        self.view.update_text_formatting()
        description = self.model.get_record_data_for_view()["description"]
        self.view.render_markdown(description)

    def zoom(self, delta: int) -> None:
        fs_cfg = THEME_CONFIG["font_sizes"]
        new_size = self.view.current_font_size + delta
        if fs_cfg["min"] <= new_size <= fs_cfg["max"]:
            self.view.current_font_size = new_size
            self.view.description_text.config(font=(THEME_CONFIG["fonts"]["body"], new_size))
            self._refresh_view_theme()

    def finish(self) -> None:
        self._save_current_changes()
        self.result_queue.put(self.model.records)
        self.view.root.quit()
        self.view.root.destroy()

    def run(self) -> List[RecordTuple]:
        self.view.root.mainloop()
        try:
            return self.result_queue.get_nowait()
        except queue.Empty:
            return []


# --- Main Application Entry ---
def main() -> None:
    # Set up command-line argument parsing
    class ArgumentParser(Tap):
        source: str
        """The path to the source database cache file."""
        destination: str | None = None
        """The path to save the corrected cache file. If not provided, overwrites the source."""

    args = ArgumentParser().parse_args()

    # Use paths from command-line arguments
    llm_cache = MethodIdCache(args.source)
    records = llm_cache.get_all()
    llm_cache.close()

    if not records:
        print(f"No records found in the source cache: {args.source}")
        return
    print(f"Loaded {len(records)} records from cache: {args.source}")

    root = tk.Tk()
    model = RecordModel(records)
    view = EditorView(root)
    controller = EditorController(model, view)

    corrected_records = controller.run()

    if not corrected_records:
        print("Correction process was cancelled.")
        return
    print(f"Correction completed. {len(corrected_records)} records processed.")

    corrected_cache = MethodIdCache(args.destination or args.source)
    # The cache expects the method_ids list to be a JSON string.
    records_to_save = [
        (id, pkg, lang, json.dumps(m_ids), desc, attempts) for id, pkg, lang, m_ids, desc, attempts in corrected_records
    ]
    corrected_cache.set_all(records_to_save)
    corrected_cache.close()
    print(f"All {len(corrected_records)} records saved to the new corrected cache: {args.destination or args.source}")


if __name__ == "__main__":
    main()

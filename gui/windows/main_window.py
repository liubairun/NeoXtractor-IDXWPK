"""Provides MainWindow class."""

import os
import re
from typing import Any, cast

from PySide6 import QtCore, QtWidgets, QtGui

from core.config import Config
from core.logger import get_logger
from core.npk.enums import NPKEntryFileCategories
from core.npk.npk_file import NPKFile
from core.wpk.wpk_file import IDXWPKFile
from core.wpk.thfb import THDIndex
from core.npk.class_types import NPKEntry, NPKEntryDataFlags, NPKReadOptions
from gui.config_manager import ConfigManager
from gui.models.npk_file_model import NPKFileModel
from gui.npk_entry_filter import NPKEntryFilter
from gui.settings_manager import SettingsManager
from gui.utils.config import save_config_manager_to_settings
from gui.utils.viewer import ALL_VIEWERS, find_best_viewer, get_viewer_display_name
from gui.widgets.npk_file_list import NPKFileList
from gui.widgets.preview_widget import PreviewWidget
from gui.windows.about_window import AboutWindow
from gui.windows.config_manager import ConfigManagerWindow
from gui.windows.settings_window import SettingsWindow
from gui.windows.viewer_tab_window import ViewerTabWindow

class MainWindow(QtWidgets.QMainWindow):
    """Main window class."""

    _loading_cancelled = False

    # Custom signals for thread-safe UI updates
    update_progress_signal = QtCore.Signal(int)
    update_model_signal = QtCore.Signal(int)
    loading_complete_signal = QtCore.Signal()

    _config_list_refreshing = False

    _viewer_windows: dict[Any, ViewerTabWindow] = {}

    def __init__(self):
        super().__init__()

        self.app = cast(QtCore.QCoreApplication, QtWidgets.QApplication.instance())

        # Connect signals to slots
        self.update_progress_signal.connect(self._update_progress)
        self.update_model_signal.connect(self._update_model)
        self.loading_complete_signal.connect(self._loading_complete)

        self.setWindowTitle("NeoXtractor-IDXWPK")

        self.config: Config | None = None

        self.config_manager: ConfigManager = self.app.property("config_manager")
        self.settings_manager: SettingsManager = self.app.property("settings_manager")

        self.main_layout = QtWidgets.QHBoxLayout()

        self.control_layout = QtWidgets.QVBoxLayout()

        self.config_section = QtWidgets.QHBoxLayout()

        self.active_config_label = QtWidgets.QLabel("Active Config:")
        self.active_config_label.setStyleSheet("font-weight: bold;")
        self.active_config_label.setFixedWidth(100)
        self.config_section.addWidget(self.active_config_label)

        self.active_config = QtWidgets.QComboBox()
        self.active_config.setMinimumWidth(200)
        self.active_config.currentIndexChanged.connect(self.on_config_changed)
        self.config_section.addWidget(self.active_config)

        self.control_layout.addLayout(self.config_section)

        self.list_widget = NPKFileList(self)
        self.list_widget.preview_entry.connect(lambda _row, entry: self.preview_widget.set_file(entry))
        def open_tab_window_for_entry(_row: int, entry: NPKEntry, viewer: type | None = None):
            if viewer is None:
                viewer = find_best_viewer(entry.extension, bool(entry.data_flags & NPKEntryDataFlags.TEXT))
            wnd = self._get_tab_window_for_viewer(viewer)
            wnd.load_file(entry.data, entry.filename)
            wnd.show()
        self.list_widget.open_entry.connect(open_tab_window_for_entry)
        self.list_widget.open_entry_with.connect(open_tab_window_for_entry)

        self.filter = NPKEntryFilter(self.list_widget)

        self.filter_section = QtWidgets.QVBoxLayout()

        self.filter_label = QtWidgets.QLabel("Filters")
        self.filter_label.setStyleSheet("font-weight: bold;")
        self.filter_section.addWidget(self.filter_label)

        self.name_filter_input = QtWidgets.QLineEdit()
        self.name_filter_input.setPlaceholderText("Search by filename...")
        def filter_text_changed():
            self.filter.filter_string = self.name_filter_input.text().lower()
            self.filter.apply_filter()
        self.name_filter_input.textChanged.connect(filter_text_changed)
        self.filter_section.addWidget(self.name_filter_input)

        self.filter_checkbox_section = QtWidgets.QGridLayout()
        self.filter_checkbox_section.setContentsMargins(0, 0, 0, 0)
        self.filter_checkbox_section.setHorizontalSpacing(12)
        self.filter_checkbox_section.setVerticalSpacing(6)

        self.filter_binary_filter = QtWidgets.QCheckBox("Binary Files")
        self.filter_binary_filter.setChecked(True)
        def filter_binary_filter_changed(checked: bool):
            self.filter.include_binary = checked
            self.filter.apply_filter()
        self.filter_binary_filter.toggled.connect(filter_binary_filter_changed)
        self.filter_checkbox_section.addWidget(self.filter_binary_filter, 0, 0)

        self.filter_text_filter = QtWidgets.QCheckBox("Text Files")
        self.filter_text_filter.setChecked(True)
        def filter_text_filter_changed(checked: bool):
            self.filter.include_text = checked
            self.filter.apply_filter()
        self.filter_text_filter.toggled.connect(filter_text_filter_changed)
        self.filter_checkbox_section.addWidget(self.filter_text_filter, 0, 1)

        self.filter_slot_filter = QtWidgets.QCheckBox("Slot Files")
        self.filter_slot_filter.setChecked(True)
        def filter_slot_filter_changed(checked: bool):
            self.filter.include_slot = checked
            self.filter.apply_filter()
        self.filter_slot_filter.toggled.connect(filter_slot_filter_changed)
        self.filter_checkbox_section.addWidget(self.filter_slot_filter, 0, 2)

        self.filter_section.addLayout(self.filter_checkbox_section)

        self.entry_category_filter_combobox = QtWidgets.QComboBox()
        self.entry_category_filter_combobox.addItem("All", None)
        for i in NPKEntryFileCategories:
            self.entry_category_filter_combobox.addItem(i.value, i)
        self.entry_category_filter_combobox.setCurrentIndex(0)
        def filter_type_changed(index: int):
            self.filter.filter_type = self.entry_category_filter_combobox.itemData(index)
            self.mesh_biped_head_filter_checkbox.setVisible(self.filter.filter_type == NPKEntryFileCategories.MESH)
            self.filter.apply_filter()
        self.entry_category_filter_combobox.currentIndexChanged.connect(filter_type_changed)
        self.filter_section.addWidget(self.entry_category_filter_combobox)

        self.mesh_biped_head_filter_checkbox = QtWidgets.QCheckBox("Only 'biped head' meshes")
        self.mesh_biped_head_filter_checkbox.setVisible(False)
        def filter_mesh_biped_head_changed(checked: bool):
            self.filter.mesh_biped_head = checked
            self.filter.apply_filter()
        self.mesh_biped_head_filter_checkbox.toggled.connect(filter_mesh_biped_head_changed)
        self.filter_section.addWidget(self.mesh_biped_head_filter_checkbox)

        self.control_layout.addLayout(self.filter_section)
        self.control_layout.addWidget(self.list_widget)

        self.progress_bar = QtWidgets.QProgressBar(self)
        self.progress_bar.setVisible(False)
        self.control_layout.addWidget(self.progress_bar)

        self.cancel_button = QtWidgets.QPushButton("Cancel")
        self.cancel_button.setStatusTip("Cancel loading the archive file.")
        self.cancel_button.setVisible(False)
        def cancel_loading():
            self._loading_cancelled = True
        self.cancel_button.clicked.connect(cancel_loading)
        self.control_layout.addWidget(self.cancel_button)

        def extract_all(visible_only: bool = False):
            model = self.list_widget.model()
            all_indexes = [model.index(i, 0) for i in range(model.rowCount())]

            if visible_only:
                indexes = [idx for idx in all_indexes if not self.list_widget.isRowHidden(idx.row())]
            else:
                indexes = all_indexes
            self.list_widget.extract_entries(indexes)

        self.extract_button_widget = QtWidgets.QWidget()
        self.extract_button_widget.setVisible(False)

        self.extract_buttons = QtWidgets.QHBoxLayout()
        self.extract_button_widget.setLayout(self.extract_buttons)

        self.extract_all = QtWidgets.QPushButton("Extract All")
        self.extract_all.setStatusTip("Extract all files in the archive.")
        self.extract_all.clicked.connect(lambda: extract_all(False))
        self.extract_buttons.addWidget(self.extract_all)

        self.extract_filtered = QtWidgets.QPushButton("Extract Filtered")
        self.extract_filtered.setStatusTip("Extract all files in the list.")
        self.extract_filtered.clicked.connect(lambda: extract_all(True))

        self.extract_buttons.addWidget(self.extract_filtered)

        self.control_layout.addWidget(self.extract_button_widget)

        # Container for the control layout to limit its width
        control_widget = QtWidgets.QWidget()
        control_widget.setLayout(self.control_layout)
        control_widget.setMaximumWidth(500)
        self.main_layout.addWidget(control_widget, stretch=1)

        self.preview_widget = PreviewWidget(self)
        self.main_layout.addWidget(self.preview_widget, stretch=2)

        # Create a central widget and set the layout on it
        self.central_widget = QtWidgets.QWidget()
        self.central_widget.setLayout(self.main_layout)
        self.setCentralWidget(self.central_widget)

        self.open_file_action: QtGui.QAction
        self.unload_npk_action: QtGui.QAction

        def file_menu() -> QtWidgets.QMenu:
            menu = QtWidgets.QMenu(title="File")

            open_file = QtGui.QAction(
                self.style().standardIcon(QtWidgets.QStyle.StandardPixmap.SP_DirOpenIcon),
                "Open File",
                self
            )
            open_file.setStatusTip("Open a supported archive file.")
            open_file.setShortcut("Ctrl+O")
            menu.addAction(open_file)

            def open_file_dialog():
                if self.config is None:
                    QtWidgets.QMessageBox.warning(
                        self,
                        "No Config Selected",
                        "Please select a config before opening a file."
                    )
                    return
                file_path, _ = QtWidgets.QFileDialog.getOpenFileName(
                    self,
                    "Open Archive File",
                    "",
                    "Supported Files (*.npk *.expk *.idx *.wpk);;NPK Files (*.npk *.expk);;IDX Files (*.idx);;WPK Files (*.wpk);;All Files (*)"
                )
                if file_path:
                    self.load_archive(file_path)

            open_file.triggered.connect(open_file_dialog)
            self.open_file_action = open_file

            unload_npk = QtGui.QAction(
                self.style().standardIcon(QtWidgets.QStyle.StandardPixmap.SP_DialogCancelButton),
                "Unload Archive",
                self
            )
            unload_npk.setStatusTip("Unload the current archive file.")
            unload_npk.setShortcut("Ctrl+W")
            unload_npk.setEnabled(False)  # Initially disabled
            unload_npk.triggered.connect(self.unload_npk)
            menu.addAction(unload_npk)
            self.unload_npk_action = unload_npk

            menu.addSeparator()

            config_manager = QtGui.QAction(
                self.style().standardIcon(
                    QtWidgets.QStyle.StandardPixmap.SP_FileDialogContentsView
                ),
                "Config Manager",
                self
            )
            config_manager.setStatusTip("Open the Config Manager.")
            config_manager.setShortcut("Ctrl+M")

            def open_config_manager():
                dialog = ConfigManagerWindow(self.config_manager)
                dialog.exec()
                save_config_manager_to_settings(self.config_manager, self.app.property("settings_manager"))
                self.refresh_config_list()

            config_manager.triggered.connect(open_config_manager)

            menu.addAction(config_manager)

            return menu

        self.menuBar().addMenu(file_menu())

        settings_action = self.menuBar().addAction("Settings")
        settings_action.setStatusTip("Open Settings window.")
        settings_action.triggered.connect(
            lambda: SettingsWindow(self.settings_manager, self).exec()
        )

        def tools_menu() -> QtWidgets.QMenu:
            menu = QtWidgets.QMenu("Tools")

            for viewer in ALL_VIEWERS:
                menu.addAction(
                    get_viewer_display_name(viewer),
                    lambda v=viewer: self._get_tab_window_for_viewer(v).show()
                )

            menu.addSeparator()
            menu.addAction(
                "Resolve Paths from THFB (.thy)...",
                self._resolve_paths_from_thy
            )

            return menu

        self.menuBar().addMenu(tools_menu())

        self.menuBar().addAction("About",
            lambda: AboutWindow(self).exec()
        )

        self.refresh_config_list()

    def _get_tab_window_for_viewer(self, viewer: Any) -> ViewerTabWindow:
        if viewer not in self._viewer_windows:
            self._viewer_windows[viewer] = ViewerTabWindow(viewer)
        return self._viewer_windows[viewer]

    def get_tab_windows(self) -> list[ViewerTabWindow]:
        """Get all viewer tab windows."""
        return list(self._viewer_windows.values())

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        force_close = False
        for viewer_window in self._viewer_windows.values():
            if force_close:
                viewer_window.close()
                continue
            if viewer_window.isVisible():
                if QtWidgets.QMessageBox.warning(
                    self,
                    "Close Viewers",
                    "There are still viewer windows open.\n" +
                    "Are you sure you want to quit?",
                    buttons=QtWidgets.QMessageBox.StandardButton.Ok | QtWidgets.QMessageBox.StandardButton.Cancel,
                    defaultButton=QtWidgets.QMessageBox.StandardButton.Cancel,
                ) == QtWidgets.QMessageBox.StandardButton.Ok:
                    force_close = True
                    viewer_window.close()
                else:
                    event.ignore()
                    return

    def unload_npk(self):
        """Unload the Archive file."""

        if self.app.property("npk_file") is None:
            return

        self.setWindowTitle("NeoXtractor-IDXWPK")
        self.app.setProperty("npk_file", None)
        self.list_widget.refresh_npk_file()
        self.extract_button_widget.setVisible(False)
        self.preview_widget.clear()
        self.unload_npk_action.setEnabled(False)
        get_logger().info("Archive file unloaded.")

    def refresh_config_list(self):
        """Refresh the config list from the config manager."""
        previous_config = self.config

        self._config_list_refreshing = True

        self.active_config.clear()
        for i, config in enumerate(self.config_manager.configs):
            self.active_config.addItem(config.name)
            if previous_config == config:
                self.active_config.setCurrentIndex(i)

        self._config_list_refreshing = False

        # Trigger the config change event
        self.on_config_changed(self.active_config.currentIndex())

    def on_config_changed(self, index: int):
        """Handle config change."""

        if self._config_list_refreshing:
            return

        previous_config = self.config

        if index == -1:
            self.config = None
        else:
            self.config = self.config_manager.configs[index]

        if previous_config != self.config:
            if previous_config is not None and self.app.property("npk_file") is not None and \
                QtWidgets.QMessageBox.warning(
                    self,
                    "Archive File loaded",
                    "Changing the config will unload the Archive file.\n" +
                    "Are you sure you want to continue?",
                    buttons=QtWidgets.QMessageBox.StandardButton.Ok | QtWidgets.QMessageBox.StandardButton.Cancel,
                    defaultButton=QtWidgets.QMessageBox.StandardButton.Cancel,
            ) == QtWidgets.QMessageBox.StandardButton.Cancel:
                # Restore the previous config selection
                self.config = previous_config
                self.active_config.setCurrentIndex(self.active_config.findText(previous_config.name))
                return

            self.unload_npk()

            self.app.setProperty("game_config", self.config)

            get_logger().info("Config changed to: %s", self.config.name if self.config else "None")

    def load_archive(self, path: str):
        """Load a supported archive file and populate the list widget."""

        self.unload_npk()

        self._loading_cancelled = False

        self.setWindowTitle(f"NeoXtractor-IDXWPK - {os.path.basename(path)}")

        self.open_file_action.setEnabled(False)
        self.active_config.setEnabled(False)
        self.progress_bar.setVisible(True)

        self.progress_bar.setFormat("Reading archive file...")
        self.progress_bar.setRange(0, 0)

        self.list_widget.setDisabled(True)

        read_options = self.config.read_options if self.config else None
        if read_options is None:
            # No read options set, use default
            read_options = NPKReadOptions()

        ext = os.path.splitext(path)[1].lower()
        if ext in (".npk", ".expk"):
            archive_file = NPKFile(path, read_options)
        elif ext in (".idx", ".wpk"):
            archive_file = IDXWPKFile(path, read_options)
        else:
            raise ValueError(f"Unsupported archive type: {path}")

        self.app.setProperty("npk_file", archive_file)

        self.list_widget.refresh_npk_file()

        self.progress_bar.setFormat("Loading entries... (%v/%m)")
        self.progress_bar.setRange(0, archive_file.file_count)
        self.progress_bar.setValue(0)

        def _load_entries():
            for i in range(archive_file.file_count):
                if self._loading_cancelled:
                    break
                archive_file.read_entry(i)
                self.update_model_signal.emit(i)
                self.update_progress_signal.emit(i + 1)
            self.loading_complete_signal.emit()

        QtCore.QThreadPool.globalInstance().start(_load_entries)

        self.cancel_button.setVisible(True)


    def load_npk(self, path):
        """Compatibility wrapper for older call sites."""
        self.load_archive(path)

    def _update_progress(self, value):
        """Update progress bar value from the signal."""
        self.progress_bar.setValue(value)

    def _update_model(self, index):
        """Update model from the signal."""
        model = cast(NPKFileModel, self.list_widget.model())
        idx = model.index(index)
        model.get_filename(idx, invalidate_cache=True)
        self.list_widget.update(idx)

    def _loading_complete(self):
        """Handle completion of loading from the signal."""
        # Restore normal selection behavior and style when loading is complete
        self.list_widget.setDisabled(False)
        self.open_file_action.setEnabled(True)
        self.active_config.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.cancel_button.setVisible(False)
        self.extract_button_widget.setVisible(True)
        self.unload_npk_action.setEnabled(True)
        if self._loading_cancelled:
            self.unload_npk()
        else:
            # This causes all the entries to be read. Making the cancelling not working and stuck the thread.
            self.filter.apply_filter()

    def _resolve_paths_from_thy(self):
        """Resolve hashed WPK/IDX entry names using a NeoX3 THFB (.thy) table."""
        archive = self.app.property("npk_file")
        if archive is None:
            QtWidgets.QMessageBox.information(
                self,
                "No Archive Open",
                "Please open an .idx / .wpk archive first.",
            )
            return

        # Auto-detect sibling ../thd/<stem>.thy if present
        default_dir = ""
        base_stem = getattr(archive, "base_stem", "")
        base_dir = getattr(archive, "base_dir", "")
        if base_dir and base_stem:
            cand_thy = os.path.normpath(os.path.join(base_dir, "..", "thd", f"{base_stem}.thy"))
            if os.path.exists(cand_thy):
                default_dir = cand_thy
            else:
                default_dir = os.path.normpath(os.path.join(base_dir, "..", "thd"))

        thy_path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self,
            "Select THFB (.thy) Table",
            default_dir,
            "THFB Table (*.thy);;All Files (*)",
        )
        if not thy_path:
            return

        # Guess mount prefix from stem (e.g. chr_player -> chr/player/)
        guessed_prefix = f"{base_stem.replace('_', '/')}/" if base_stem.startswith("chr_") else ""
        mount_prefix, ok = QtWidgets.QInputDialog.getText(
            self,
            "Mount Prefix",
            "Package mount prefix to strip (leave empty if paths are already relative):",
            text=guessed_prefix,
        )
        if not ok:
            return

        try:
            thd = THDIndex.from_thy(thy_path, mount_prefix=mount_prefix)
        except Exception as exc:
            QtWidgets.QMessageBox.critical(self, "THFB Error", f"Failed to parse .thy file:\n{exc}")
            return

        # Auto-harvest candidate paths from game logs + loaded archive text entries
        path_re = re.compile(r"[A-Za-z0-9_./\\-]+\.[A-Za-z0-9]{2,12}")
        candidates = set()

        def harvest_text(text: str) -> None:
            for m in path_re.findall(text):
                if "/" in m or "\\" in m:
                    candidates.add(m)

        # 1. Harvest from game root log*.txt files
        game_root = os.path.normpath(os.path.join(base_dir, "..")) if base_dir else ""
        if game_root and os.path.isdir(game_root):
            for fn in os.listdir(game_root):
                if fn.lower().startswith("log") and fn.lower().endswith(".txt"):
                    try:
                        harvest_text(open(os.path.join(game_root, fn), "r", encoding="utf-8", errors="ignore").read())
                    except Exception:
                        pass

        # 2. Harvest from already-loaded text/XML/JSON entries (.mtl, .mtg, .gim, .xml, .trackgroup, .animconfig)
        for entry in getattr(archive, "entries", {}).values():
            data = getattr(entry, "data", None)
            if data and len(data) <= 524288 and (data.startswith(b"<") or data.startswith(b"{")):
                harvest_text(data.decode("utf-8", errors="ignore"))

        # 3. Derive sibling extensions for textures, models, skeletons, and animation configs
        model_exts = (".gim", ".mesh", ".mtg", ".skeleton", ".skl", ".animconfig", ".trackgroup", ".gis", ".ag")
        derived = set()
        for p in candidates:
            low = p.lower()
            if low.endswith(".tga"):
                derived.add(p[:-4] + ".dds")
            elif low.endswith((".gim", ".mesh", ".mtg")):
                stem = p.rsplit(".", 1)[0]
                for ext in model_exts:
                    derived.add(stem + ext)
        candidates.update(derived)

        name_map = thd.build_name_map(candidates)
        if not name_map:
            QtWidgets.QMessageBox.information(
                self,
                "No Matches",
                f"Checked {len(candidates)} candidate paths against {len(thd)} .thy entries, but found 0 matches.\n"
                f"Check that the mount prefix ('{mount_prefix}') matches the archive.",
            )
            return

        # Apply resolved names to matching archive entries (both index and loaded entry)
        matched_entries = 0
        loaded_entries = getattr(archive, "entries", {})
        for i, idx_obj in enumerate(archive.indices):
            raw_hex = getattr(idx_obj, "raw_hash_hex", "") or str(idx_obj.filename).split(".", 1)[0]
            resolved = name_map.get(raw_hex)
            if resolved:
                idx_obj.filename = resolved
                if i in loaded_entries:
                    loaded_entries[i].filename = resolved
                matched_entries += 1

        # Refresh file list model cache
        model = cast(NPKFileModel, self.list_widget.model())
        if hasattr(model, "_file_names_cache"):
            model._file_names_cache.clear()
        self.list_widget.refresh_npk_file()
        self.filter.apply_filter()

        QtWidgets.QMessageBox.information(
            self,
            "Paths Resolved",
            f"Resolved {matched_entries} archive entries (from {len(name_map)} .thy matches out of {len(candidates)} candidate paths).",
        )

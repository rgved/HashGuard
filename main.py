import os
import json
from itertools import count
from datetime import datetime
import sys
from core.hash_checker import create_baseline, check_tampering, calculate_hash
from core.event_monitor import read_security_logs
from core.alert_notifier import send_alert_email
from core.usb_monitor import USBDriveMonitor

from PyQt5.QtWidgets import QFileDialog

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QTabWidget, QWidget,
    QVBoxLayout, QLabel, QPushButton, QTextEdit, QTableWidget,
    QTableWidgetItem
)
from PyQt5.QtWidgets import QSplitter, QTreeWidget, QTreeWidgetItem, QHeaderView
from PyQt5.QtCore import Qt, QTimer, pyqtSignal
from PyQt5.QtGui import QIcon
from PyQt5.QtWidgets import QStackedWidget, QLineEdit, QHBoxLayout

class HashGuard(QMainWindow):
    usb_file_detected = pyqtSignal(str)

    def __init__(self):
        super().__init__()

        self.setWindowTitle("HashGuard - Cyber Forensic Tool")
        self.setGeometry(100, 100, 900, 600)

        self.toolbar_label = None

        self.setStyleSheet("""
            QMainWindow {
                background-color: #f4f7fb;
            }
            QWidget {
                font-size: 12px;
            }
            QPushButton {
                background-color: #1e3a5f;
                color: white;
                border: none;
                border-radius: 8px;
                padding: 8px 14px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #29507f;
            }
            QPushButton:disabled {
                background-color: #8ea1b5;
                color: #eef2f7;
            }
            QLineEdit, QTextEdit, QTreeWidget, QTableWidget {
                border: 1px solid #d6deea;
                border-radius: 10px;
            }
            QTableWidget {
                background-color: white;
                gridline-color: #d9d9d9;
                font-size: 12px;
            }
            QHeaderView::section {
                background-color: #e9eef5;
                padding: 6px;
                border: 1px solid #d9d9d9;
            }
            QTreeWidget {
                background-color: white;
            }
            """)

        # Tabs
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)

        self.lab_state = {
        "usb_inserted": False,
        "sam_copied": False,
        "hash_dumped": False,
        "password_cracked": False,
        "admin_privileges_assigned": False,
        "baseline_created": False,
        "baseline_files": [],
        "copied_files": []
        }
        self.icons = {
            "folder": QIcon("icons/folder.png"),
            "file": QIcon("icons/file.png"),
            "registry": QIcon("icons/registry.png"),
            "usb": QIcon("icons/usb.png")
        }
        self.current_folder = "System32"
        self.usb_files = []
        self.pending_kali_command = None
        self.kali_fullscreen_active = False
        self.sim_toolbar = None
        self.sim_main_splitter = None
        self.sim_vertical_splitter = None
        self.sim_controls_widget = None
        self.sim_log_widget = None
        self.last_alert_signature = None
        self.last_usb_alert_signature = None
        self.simulated_alerts = []
        self.usb_monitor = None
        self.real_usb_poll_timer = None
        self.log_refresh_timer = None
        self.real_monitoring_active = False
        self.known_removable_drives = set()
        self.baseline_hash_map = {}
        self.detected_usb_file_paths = set()
        self.chatbot_base_prompt = (
            "You are HashGuard Bot, an assistant for the HashGuard cyber forensics "
            "simulation project only. Answer only questions related to this project, "
            "including file integrity monitoring, Windows credential attack detection, "
            "USB exfiltration simulation, pass-the-hash workflow, Kali command simulation, "
            "the PyQt interface, project files, and forensic log interpretation. "
            "If a question is unrelated to HashGuard, refuse briefly and redirect the user "
            "to ask about the project."
        )
        self.usb_file_detected.connect(self.process_real_usb_file_detected)
        self.load_baseline_hashes()
        # self.folder_tree.itemDoubleClicked.connect(self.open_folder)
        

        # Add tabs
        self.tabs.addTab(self.file_integrity_tab(), "File Integrity")
        self.tabs.addTab(self.credential_logs_tab(), "Credential Logs")
        self.tabs.addTab(self.simulation_tab(), "Simulation Lab")
        self.tabs.addTab(self.chatbot_tab(), "Chatbot")

    # ---------------- File Integrity Tab ----------------
    def file_integrity_tab(self):
        tab = QWidget()
        layout = QVBoxLayout()

        layout.addWidget(QLabel("File Tampering Detection"))

        self.selected_folder = ""

        # Buttons
        select_button = QPushButton("Select Folder")
        select_button.clicked.connect(self.select_folder)
        layout.addWidget(select_button)

        baseline_button = QPushButton("Create Baseline")
        baseline_button.clicked.connect(self.create_baseline_ui)
        layout.addWidget(baseline_button)

        scan_button = QPushButton("Scan for Tampering")
        scan_button.clicked.connect(self.scan_tampering_ui)
        layout.addWidget(scan_button)

        # Results Table
        self.hash_table = QTableWidget()
        self.hash_table.setColumnCount(2)
        self.hash_table.setHorizontalHeaderLabels(["File Path", "Status"])
        layout.addWidget(self.hash_table)

        tab.setLayout(layout)
        return tab

    def scan_files(self):
        self.hash_output.append("🔍 Scanning files... (hash check will go here)")

    # ---------------- Credential Logs Tab ----------------
    def credential_logs_tab(self):
        tab = QWidget()
        layout = QVBoxLayout()

        layout.addWidget(QLabel("Windows Credential Attack Detection"))

        self.log_table = QTableWidget()
        self.log_table.setColumnCount(4)
        self.log_table.setHorizontalHeaderLabels(
            ["Timestamp", "Event", "Risk", "Status"]
        )
        self.log_table.setColumnWidth(0, 180)
        self.log_table.setColumnWidth(1, 220)
        self.log_table.setColumnWidth(2, 100)
        self.log_table.setColumnWidth(3, 150)

        layout.addWidget(self.log_table)

        start_button = QPushButton("Start Log Monitoring")
        start_button.clicked.connect(self.start_log_monitoring)
        layout.addWidget(start_button)

        self.real_monitor_status = QLabel("Real USB monitoring: Off")
        layout.addWidget(self.real_monitor_status)

        tab.setLayout(layout)
        return tab

    def start_log_monitoring(self):
        self.ensure_real_usb_monitoring_started()
        if not self.log_refresh_timer:
            self.log_refresh_timer = QTimer(self)
            self.log_refresh_timer.timeout.connect(self.refresh_credential_logs)
            self.log_refresh_timer.start(4000)

        self.refresh_credential_logs()

    def refresh_credential_logs(self):
        alerts = read_security_logs() + self.simulated_alerts
        self.lab_state["admin_privileges_assigned"] = any(
            event_name == "Admin Privileges Assigned"
            for _, event_name, _, _ in alerts
        )

        self.log_table.setRowCount(0)

        for row_number, (time, event, risk, status) in enumerate(alerts):
            self.log_table.insertRow(row_number)
            self.log_table.setItem(row_number, 0, QTableWidgetItem(time))
            self.log_table.setItem(row_number, 1, QTableWidgetItem(event))
            self.log_table.setItem(row_number, 2, QTableWidgetItem(risk))
            self.log_table.setItem(row_number, 3, QTableWidgetItem(status))

        self.send_attack_alert_if_needed(alerts)
        self.evaluate_usb_exfiltration_alert()
        print("Alerts found:", len(alerts))

    def ensure_real_usb_monitoring_started(self):
        if self.real_monitoring_active:
            return

        self.usb_monitor = USBDriveMonitor(self.handle_real_usb_file_detected)
        self.real_usb_poll_timer = QTimer(self)
        self.real_usb_poll_timer.timeout.connect(self.sync_real_usb_monitoring)
        self.real_usb_poll_timer.start(3000)
        self.real_monitoring_active = True
        self.real_monitor_status.setText("Real USB monitoring: On")
        self.sync_real_usb_monitoring()

    def sync_real_usb_monitoring(self):
        if not self.usb_monitor:
            return

        added_drives, removed_drives = self.usb_monitor.sync()
        current_drives = set(self.usb_monitor.observers.keys())

        for drive in added_drives:
            self.known_removable_drives.add(drive)
            self.lab_state["usb_inserted"] = True
            self.record_simulated_alert(
                "USB Inserted",
                "LOW",
                "Connection detected",
                drive
            )
            self.sim_output.append(f"LOW -> USB detected on {drive}\n")

        for drive in removed_drives:
            self.known_removable_drives.discard(drive)
            self.record_simulated_alert(
                "USB Removed",
                "INFO",
                "Disconnected",
                drive
            )
            self.sim_output.append(f"INFO -> USB removed from {drive}\n")

        self.lab_state["usb_inserted"] = bool(current_drives)
        self.evaluate_usb_exfiltration_alert()

    def handle_real_usb_file_detected(self, file_path):
        self.usb_file_detected.emit(file_path)

    def process_real_usb_file_detected(self, file_path):
        normalized_path = os.path.normcase(os.path.abspath(file_path))
        if normalized_path in self.detected_usb_file_paths:
            return

        if not os.path.exists(file_path):
            return

        try:
            file_hash = calculate_hash(file_path)
        except Exception:
            return

        if not file_hash:
            return

        baseline_source = self.baseline_hash_map.get(file_hash)
        if not baseline_source:
            return

        self.detected_usb_file_paths.add(normalized_path)
        copied_name = os.path.basename(file_path)
        baseline_name = os.path.basename(baseline_source)
        if copied_name not in self.usb_files:
            self.usb_files.append(copied_name)
        if copied_name not in self.lab_state["copied_files"]:
            self.lab_state["copied_files"].append(copied_name)

        self.record_simulated_alert(
            "File Access on USB Drive",
            "HIGH",
            "Possible Exfiltration",
            f"{copied_name} matched baseline file {baseline_name}"
        )
        self.sim_output.append(
            f"HIGH -> Real USB copy detected: {copied_name} matched baseline file {baseline_name}\n"
        )
        self.evaluate_usb_exfiltration_alert()

    def send_attack_alert_if_needed(self, alerts):
        attack_signature = self.detect_password_attack_signature(alerts)
        if not attack_signature or attack_signature == self.last_alert_signature:
            return

        email_body = (
            "HashGuard detected a possible password attack sequence on your system.\n\n"
            "Matched indicators:\n"
            f"{attack_signature}\n\n"
            "This alert was generated by the HashGuard credential logs monitor."
        )

        if send_alert_email(
            subject="ALERT! possible password attack detected on your system",
            body=email_body
        ):
            self.last_alert_signature = attack_signature

    def detect_password_attack_signature(self, alerts):
        event_names = [event_name for _, event_name, _, _ in alerts]

        required_events = [
            "Admin Privileges Assigned",
            "SAM Access Attempt",
            "File Access on USB Drive"
        ]

        if not all(event in event_names for event in required_events):
            return None

        sequence_lines = [
            "1. Admin privileges granted",
            "2. Credential store folder accessed",
            "3. Sensitive data accessed on removable media"
        ]
        return "\n".join(sequence_lines)

    def open_folder(self, item, column):
        folder_name = item.text(0)

        if folder_name == "System32":
            self.current_folder = "System32"
            self.toolbar_label.setText("This PC  >  Windows  >  System32")
            self.populate_windows_files()

        elif "USB" in folder_name:
            self.current_folder = "USB"
            self.toolbar_label.setText("This PC  >  USB (E:)")
            self.populate_usb_files()

    def get_expected_copy_targets(self):
        return {
            "sam": "sam.save",
            "system": "system.save"
        }

    def get_detected_copied_baseline_files(self):
        if not self.lab_state["baseline_created"]:
            return []

        baseline_name_map = {}
        for path in self.lab_state["baseline_files"]:
            base_name = os.path.basename(path)
            baseline_name_map[base_name.lower()] = base_name

        copied_names = {
            file_name.lower()
            for file_name in self.lab_state["copied_files"]
        }

        detected_files = [
            original_name
            for lower_name, original_name in baseline_name_map.items()
            if lower_name in copied_names
        ]

        for source_name, copied_name in self.get_expected_copy_targets().items():
            if source_name in baseline_name_map and copied_name in copied_names:
                original_name = baseline_name_map[source_name]
                if original_name not in detected_files:
                    detected_files.append(original_name)

        return detected_files

    def evaluate_usb_exfiltration_alert(self):
        copied_files = self.get_detected_copied_baseline_files()

        if not self.lab_state["baseline_created"]:
            return

        if not self.lab_state["usb_inserted"]:
            return

        if not self.lab_state["admin_privileges_assigned"]:
            return

        if not copied_files:
            return

        alert_signature = "|".join(copied_files)
        if alert_signature == self.last_usb_alert_signature:
            return

        copied_text = ", ".join(copied_files)
        self.sim_output.append(
            f"HIGH -> Baseline-backed USB copy detected for {copied_text}"
        )
        self.sim_output.append(
            "Alert condition met: baseline created, USB inserted, admin privileges assigned.\n"
        )
        self.record_simulated_alert(
            "File Access on USB Drive",
            "HIGH",
            "Possible Exfiltration",
            copied_text
        )
        if send_alert_email(
            subject="ALERT! baseline-backed USB copy detected",
            body=(
                "HashGuard detected a simulated USB exfiltration pattern.\n\n"
                f"Copied baseline files: {copied_text}\n"
                "Conditions met:\n"
                "1. Baseline created\n"
                "2. USB inserted\n"
                "3. Admin privileges assigned"
            )
        ):
            self.sim_output.append("Alert email sent.\n")
        else:
            self.sim_output.append("Alert generated in-app. Email not sent; check .env settings.\n")
        self.last_usb_alert_signature = alert_signature

    def record_simulated_alert(self, event_name, risk, status, message=""):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        status_text = status if not message else f"{status} ({message})"
        self.simulated_alerts.append((timestamp, event_name, risk, status_text))
        if len(self.simulated_alerts) > 50:
            self.simulated_alerts = self.simulated_alerts[-50:]

    def assign_admin_privileges(self):
        if self.lab_state["admin_privileges_assigned"]:
            self.sim_output.append("Admin privileges already assigned.\n")
            return

        self.lab_state["admin_privileges_assigned"] = True
        self.record_simulated_alert(
            "Admin Privileges Assigned",
            "HIGH",
            "Check"
        )
        self.sim_output.append("HIGH -> Admin privileges assigned")
        self.sim_output.append("Privilege escalation state updated for the simulation.\n")
        self.evaluate_usb_exfiltration_alert()

    def copy_baseline_files_to_usb(self):
        if not self.lab_state["usb_inserted"]:
            self.sim_output.append("❌ Insert USB first.\n")
            return

        if not self.lab_state["baseline_created"]:
            self.sim_output.append("❌ Create a baseline first.\n")
            return

        copied_names = [
            os.path.basename(path)
            for path in self.lab_state["baseline_files"]
        ]

        if not copied_names:
            self.sim_output.append("No baseline-tracked files are available to copy.\n")
            return

        for file_name in copied_names:
            if file_name not in self.usb_files:
                self.usb_files.append(file_name)

        self.lab_state["copied_files"] = list(self.usb_files)
        self.record_simulated_alert(
            "File Access on USB Drive",
            "HIGH",
            "Possible Exfiltration",
            ", ".join(copied_names)
        )
        self.sim_output.append("⚠ Baseline files copied to removable drive")
        self.sim_output.append(
            f"Observed copied files: {', '.join(copied_names)}\n"
        )
        self.update_status_bar(self.windows_table.rowCount())
        self.evaluate_usb_exfiltration_alert()





    # ---------------- Simulation Tab ----------------
    def simulation_tab(self):
        tab = QWidget()
        main_layout = QVBoxLayout()

        # Toolbar
        self.toolbar_label = QLabel("This PC  >  Windows  >  System32")
        self.toolbar_label.setStyleSheet("background-color: #f0f0f0; padding: 5px;")
        self.sim_toolbar = self.toolbar_label
        main_layout.addWidget(self.sim_toolbar)

        splitter = QSplitter(Qt.Horizontal)
        self.sim_main_splitter = splitter

        # ---------------- Folder Tree (Left) ----------------
        self.folder_tree = QTreeWidget()
        self.folder_tree.setHeaderLabel("Folders")
        self.folder_tree.itemDoubleClicked.connect(self.open_folder)

        this_pc = QTreeWidgetItem(["This PC"])
        this_pc.setIcon(0, self.icons["folder"])

        windows = QTreeWidgetItem(["Windows"])
        windows.setIcon(0, self.icons["folder"])

        system32 = QTreeWidgetItem(["System32"])
        system32.setIcon(0, self.icons["folder"])

        usb = QTreeWidgetItem(["USB (E:)"])
        usb.setIcon(0, self.icons["usb"])

        this_pc.addChild(windows)
        windows.addChild(system32)
        this_pc.addChild(usb)

        self.folder_tree.addTopLevelItem(this_pc)
        self.folder_tree.expandAll()

        splitter.addWidget(self.folder_tree)

        # ---------------- Right Panel with Mode Switching ----------------
        right_container = QWidget()
        right_layout = QVBoxLayout()

        # Mode buttons
        mode_layout = QHBoxLayout()

        windows_mode_btn = QPushButton("Windows Environment")
        windows_mode_btn.clicked.connect(lambda: self.sim_stack.setCurrentIndex(0))

        kali_mode_btn = QPushButton("Kali Environment")
        kali_mode_btn.clicked.connect(self.show_kali_panel)

        mode_layout.addWidget(windows_mode_btn)
        mode_layout.addWidget(kali_mode_btn)
        mode_layout.addStretch()

        self.sim_fullscreen_btn = QPushButton("Kali Full Screen")
        self.sim_fullscreen_btn.clicked.connect(self.toggle_kali_fullscreen)
        mode_layout.addWidget(self.sim_fullscreen_btn)

        self.sim_controls_widget = QWidget()
        self.sim_controls_widget.setLayout(mode_layout)
        right_layout.addWidget(self.sim_controls_widget)

        # Stacked widget
        self.sim_stack = QStackedWidget()

        # ========= WINDOWS PANEL =========
        windows_panel = QWidget()
        windows_layout = QVBoxLayout()

        self.windows_table = QTableWidget()
        self.windows_table.setColumnCount(3)
        self.windows_table.setHorizontalHeaderLabels(["Name", "Type", "Status"])
        self.windows_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.windows_table.setSelectionBehavior(QTableWidget.SelectRows)

        windows_layout.addWidget(self.windows_table)
        windows_panel.setLayout(windows_layout)

        # ========= KALI PANEL =========
        kali_panel = QWidget()
        kali_layout = QVBoxLayout()
        kali_layout.setSpacing(12)

        kali_header = QLabel("Kali Linux Attack Simulator")
        kali_header.setStyleSheet(
            "font-size: 18px; font-weight: 700; color: #e7edf5; padding: 4px 2px;"
        )
        kali_layout.addWidget(kali_header)

        self.kali_terminal = QTextEdit()
        self.kali_terminal.setReadOnly(True)
        self.kali_terminal.setObjectName("kaliTerminal")
        self.kali_terminal.setStyleSheet(
            """
            QTextEdit#kaliTerminal {
                background-color: #0a0f16;
                color: #8ef7a3;
                border: 1px solid #1f2a38;
                border-radius: 14px;
                padding: 14px;
                font-family: Consolas;
                font-size: 13px;
                selection-background-color: #244f35;
            }
            """
        )

        kali_input_row = QHBoxLayout()

        prompt_label = QLabel("kali@lab:~$")
        prompt_label.setStyleSheet(
            "color: #63d297; font-family: Consolas; font-size: 13px; "
            "font-weight: 700; background-color: #101721; border-radius: 10px; "
            "padding: 10px 12px;"
        )

        self.kali_input = QLineEdit()
        self.kali_input.setPlaceholderText("Enter a simulated attack command")
        self.kali_input.setStyleSheet(
            """
            QLineEdit {
                background-color: #101721;
                color: #d9ffe0;
                border: 1px solid #223042;
                border-radius: 10px;
                padding: 10px 12px;
                font-family: Consolas;
                font-size: 13px;
            }
            QLineEdit:disabled {
                color: #8ea1b5;
                background-color: #0f141d;
            }
            """
        )
        self.kali_input.returnPressed.connect(self.run_kali_command)

        kali_input_row.addWidget(prompt_label)
        kali_input_row.addWidget(self.kali_input, 1)

        kali_layout.addWidget(self.kali_terminal)
        kali_layout.addLayout(kali_input_row)

        # Make terminal expandable
        kali_layout.setStretch(1, 9)  # terminal big
        kali_layout.setStretch(2, 1)  # input small

        kali_panel.setStyleSheet(
            "background-color: #111927; border-radius: 16px; padding: 10px;"
        )

        kali_panel.setLayout(kali_layout)

        # Add panels to stack
        self.sim_stack.addWidget(windows_panel)
        self.sim_stack.addWidget(kali_panel)

        self.sim_output = QTextEdit()
        self.sim_output.setReadOnly(True)

        sim_body_widget = QWidget()
        sim_body_layout = QVBoxLayout()
        sim_body_layout.setContentsMargins(0, 0, 0, 0)
        sim_body_layout.setSpacing(10)
        sim_body_layout.addWidget(self.sim_stack)

        actions_row = QHBoxLayout()
        usb_button = QPushButton("Insert USB")
        usb_button.clicked.connect(self.insert_usb)
        actions_row.addWidget(usb_button)

        admin_button = QPushButton("Assign Admin Privileges")
        admin_button.clicked.connect(self.assign_admin_privileges)
        actions_row.addWidget(admin_button)

        baseline_copy_button = QPushButton("Copy Baseline Files to USB")
        baseline_copy_button.clicked.connect(self.copy_baseline_files_to_usb)
        actions_row.addWidget(baseline_copy_button)

        copy_button = QPushButton("Copy SAM & SYSTEM to USB")
        copy_button.clicked.connect(self.copy_sam_to_usb)
        actions_row.addWidget(copy_button)
        actions_row.addStretch()
        sim_body_layout.addLayout(actions_row)
        sim_body_widget.setLayout(sim_body_layout)

        self.sim_log_widget = QWidget()
        sim_log_layout = QVBoxLayout()
        sim_log_layout.setContentsMargins(0, 0, 0, 0)
        sim_log_layout.setSpacing(8)
        sim_log_layout.addWidget(QLabel("HashGuard Alerts"))
        sim_log_layout.addWidget(self.sim_output)
        self.sim_log_widget.setLayout(sim_log_layout)

        self.sim_vertical_splitter = QSplitter(Qt.Vertical)
        self.sim_vertical_splitter.addWidget(sim_body_widget)
        self.sim_vertical_splitter.addWidget(self.sim_log_widget)
        self.sim_vertical_splitter.setStretchFactor(0, 4)
        self.sim_vertical_splitter.setStretchFactor(1, 2)
        self.sim_vertical_splitter.setSizes([420, 180])

        right_layout.addWidget(self.sim_vertical_splitter)

        right_container.setLayout(right_layout)

        splitter.addWidget(right_container)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 4)
        splitter.setSizes([220, 680])

        main_layout.addWidget(splitter)

        self.status_label = QLabel("0 items")
        main_layout.addWidget(self.status_label)

        tab.setLayout(main_layout)

        self.populate_windows_files()

        # Initialize Kali prompt
        self.kali_terminal.append("kali@lab:~$ Type 'help' for commands\n")

        return tab
        
    def update_status_bar(self, count):
        self.status_label.setText(f"{count} items")

    def show_kali_panel(self):
        self.sim_stack.setCurrentIndex(1)
        self.kali_input.setFocus()

    def toggle_kali_fullscreen(self):
        self.show_kali_panel()

        self.kali_fullscreen_active = not self.kali_fullscreen_active

        self.sim_toolbar.setVisible(not self.kali_fullscreen_active)
        self.folder_tree.setVisible(not self.kali_fullscreen_active)
        self.sim_log_widget.setVisible(not self.kali_fullscreen_active)
        self.status_label.setVisible(not self.kali_fullscreen_active)

        if self.kali_fullscreen_active:
            self.sim_fullscreen_btn.setText("Exit Kali Full Screen")
            self.sim_main_splitter.setSizes([0, 1])
            self.sim_vertical_splitter.setSizes([1, 0])
        else:
            self.sim_fullscreen_btn.setText("Kali Full Screen")
            self.sim_main_splitter.setSizes([220, 680])
            self.sim_vertical_splitter.setSizes([420, 180])

        self.kali_input.setFocus()

    def get_command_catalog(self):
        return {
            "help": "Lists the supported simulated Kali commands and shows quick usage help.",
            "secretsdump": "Simulates extracting NTLM password hashes from copied SAM and SYSTEM files.",
            "cupp": "Simulates generating a custom password wordlist for offline cracking attempts.",
            "hashcat": "Simulates cracking a captured password hash with a prepared wordlist.",
            "evil-winrm": "Simulates opening a remote Windows shell after valid credentials are obtained.",
            "pth-login": "Simulates authenticating with a stolen NTLM hash instead of the clear-text password.",
            "cls": "Clears the simulated Kali terminal screen and redraws the prompt.",
            "describe": "Explains what a supported command does. Usage: describe <command>."
        }

    def show_command_help(self, command_name):
        catalog = self.get_command_catalog()
        description = catalog.get(command_name)

        if description:
            self.kali_terminal.append(f"[?] {command_name}: {description}\n")
        else:
            self.kali_terminal.append(
                f"[?] No description found for '{command_name}'. Type 'help' to see supported commands.\n"
            )

    def populate_windows_files(self):
        files = [
            ("SAM", "Registry File", "Protected", "registry"),
            ("SYSTEM", "Registry File", "Protected", "registry"),
            ("passwords.txt", "Text Document", "Safe", "file")
        ]

        self.windows_table.setRowCount(0)

        for row, (name, filetype, status, icon_key) in enumerate(files):
            self.windows_table.insertRow(row)

            item_name = QTableWidgetItem(name)
            item_name.setIcon(self.icons[icon_key])

            self.windows_table.setItem(row, 0, item_name)
            self.windows_table.setItem(row, 1, QTableWidgetItem(filetype))
            self.windows_table.setItem(row, 2, QTableWidgetItem(status))

        self.update_status_bar(len(files))


    def populate_usb_files(self):
        self.windows_table.setRowCount(0)

        for row, file in enumerate(self.usb_files):
            self.windows_table.insertRow(row)

            item_name = QTableWidgetItem(file)
            item_name.setIcon(self.icons["file"])

            self.windows_table.setItem(row, 0, item_name)
            self.windows_table.setItem(row, 1, QTableWidgetItem("Copied File"))
            self.windows_table.setItem(row, 2, QTableWidgetItem("On USB"))

        self.update_status_bar(len(self.usb_files))

    def insert_usb(self):
        if not self.lab_state["usb_inserted"]:
            self.lab_state["usb_inserted"] = True
            self.record_simulated_alert(
                "USB Inserted",
                "LOW",
                "Connection detected"
            )
            self.sim_output.append("🟢 USB device inserted (E:\\)")
            self.sim_output.append("LOW → USB connection detected\n")
            self.evaluate_usb_exfiltration_alert()
        else:
            self.sim_output.append("USB already inserted.\n")

    def copy_sam_to_usb(self):
        if not self.lab_state["usb_inserted"]:
            self.sim_output.append("❌ Insert USB first.\n")
            return

        if not self.lab_state["sam_copied"]:
            self.lab_state["sam_copied"] = True

            # Add files to USB
            self.usb_files.extend(["sam.save", "system.save"])
            self.lab_state["copied_files"] = list(self.usb_files)

            # Update System32 view
            for row in range(self.windows_table.rowCount()):
                file_name = self.windows_table.item(row, 0).text()
                if file_name in ["SAM", "SYSTEM"]:
                    self.windows_table.setItem(row, 2, QTableWidgetItem("Copied to USB"))

            copied_matches = self.get_detected_copied_baseline_files()
            if copied_matches:
                self.record_simulated_alert(
                    "File Access on USB Drive",
                    "HIGH",
                    "Possible Exfiltration",
                    ", ".join(copied_matches)
                )
                self.sim_output.append("⚠ Baseline-tracked files copied to removable drive")
                self.sim_output.append(
                    f"Observed copied files: {', '.join(copied_matches)}\n"
                )
            else:
                self.sim_output.append("⚠ SAM & SYSTEM copied to removable drive")
                self.sim_output.append(
                    "Baseline not prepared for these files yet. Create a baseline first.\n"
                )

            self.update_status_bar(self.windows_table.rowCount())
            self.evaluate_usb_exfiltration_alert()

        else:
            self.sim_output.append("SAM already copied.\n")





    def run_kali_command(self):
        command = self.kali_input.text().strip().lower()
        self.kali_terminal.append(f"kali@lab:~$ {command}")

        if command == "help":
            self.kali_terminal.append("Available commands:")
            self.kali_terminal.append("secretsdump  → Extract NTLM hashes")
            self.kali_terminal.append("cupp         → Generate wordlist")
            self.kali_terminal.append("hashcat      → Crack password")
            self.kali_terminal.append("evil-winrm   → Remote shell")
            self.kali_terminal.append("pth-login    → Pass-the-Hash authentication\n")

        elif command == "secretsdump":
            if not self.lab_state["sam_copied"]:
                self.kali_terminal.append("[-] No SAM file found. Copy from Windows first.\n")
            else:
                self.kali_terminal.append("[+] NTLM hashes extracted → hashes.txt\n")
                self.sim_output.append("CRITICAL → Credential dump detected")

        elif command == "cupp":
            self.kali_terminal.append("[+] Custom wordlist generated → michael.txt\n")
            self.sim_output.append("INFO → Wordlist generation activity")

        elif command == "hashcat":
            self.kali_terminal.append("[+] Password cracked → michael@123\n")
            self.sim_output.append("HIGH → Password recovery detected")

        elif command == "evil-winrm":
            self.kali_terminal.append("[+] Remote shell established using password\n")
            self.sim_output.append("MEDIUM → Remote login detected")

        elif command == "pth-login":
            self.kali_terminal.append("[+] Pass-the-Hash authentication successful\n")
            self.sim_output.append("CRITICAL → Pass-the-Hash pattern detected")

        else:
            self.kali_terminal.append("Command not recognized. Type 'help'.\n")

        self.kali_input.clear()

    def run_simulation(self):
        self.sim_output.append("▶ Replaying sample credential attack timeline...")
        self.sim_output.append("Step 1: SAM access detected")
        self.sim_output.append("Step 2: NTLM login observed")
        self.sim_output.append("Step 3: Pass-the-Hash pattern flagged")

    def run_kali_command(self):
        command = self.kali_input.text().strip().lower()
        if not command:
            return

        self.kali_terminal.append(f"kali@lab:~$ {command}")
        self.kali_terminal.append("[*] Executing simulated command...")
        self.pending_kali_command = command
        self.kali_input.setDisabled(True)
        QTimer.singleShot(1000, self.complete_kali_command)
        self.kali_input.clear()

    def complete_kali_command(self):
        command = self.pending_kali_command
        self.pending_kali_command = None

        if not command:
            self.kali_input.setDisabled(False)
            return

        parts = command.split()
        base_command = parts[0]

        if base_command == "help":
            self.kali_terminal.append("Available commands:")
            self.kali_terminal.append("secretsdump  -> Extract NTLM hashes")
            self.kali_terminal.append("cupp         -> Generate wordlist")
            self.kali_terminal.append("hashcat      -> Crack password")
            self.kali_terminal.append("evil-winrm   -> Remote shell")
            self.kali_terminal.append("pth-login    -> Pass-the-Hash authentication")
            self.kali_terminal.append("cls          -> Clear the terminal")
            self.kali_terminal.append("describe     -> Explain what a command does")
            if len(parts) > 1:
                self.show_command_help(parts[1])
            else:
                self.kali_terminal.append("")

        elif base_command == "cls":
            self.kali_terminal.clear()
            self.kali_terminal.append("kali@lab:~$ Type 'help' for commands\n")

        elif base_command == "describe":
            if len(parts) == 1:
                self.kali_terminal.append("Usage: describe <command>\n")
            else:
                self.show_command_help(parts[1])

        elif base_command == "secretsdump":
            if not self.lab_state["sam_copied"]:
                self.kali_terminal.append("[-] No SAM file found. Copy from Windows first.\n")
            else:
                self.kali_terminal.append("[+] NTLM hashes extracted -> hashes.txt\n")
                self.sim_output.append("CRITICAL -> Credential dump detected")

        elif base_command == "cupp":
            self.kali_terminal.append("[+] Custom wordlist generated -> michael.txt\n")
            self.sim_output.append("INFO -> Wordlist generation activity")

        elif base_command == "hashcat":
            self.kali_terminal.append("[+] Password cracked -> michael@123\n")
            self.sim_output.append("HIGH -> Password recovery detected")

        elif base_command == "evil-winrm":
            self.kali_terminal.append("[+] Remote shell established using password\n")
            self.sim_output.append("MEDIUM -> Remote login detected")

        elif base_command == "pth-login":
            self.kali_terminal.append("[+] Pass-the-Hash authentication successful\n")
            self.sim_output.append("CRITICAL -> Pass-the-Hash pattern detected")

        else:
            self.kali_terminal.append("Command not recognized. Type 'help'.\n")

        self.kali_input.setDisabled(False)
        self.kali_input.setFocus()

    # ---------------- Chatbot Tab ----------------
    def chatbot_tab(self):
        tab = QWidget()
        layout = QVBoxLayout()

        layout.addWidget(QLabel("Cyber Assistant Chatbot"))

        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        layout.addWidget(self.chat_display)

        self.chat_input = QTextEdit()
        self.chat_input.setFixedHeight(50)
        layout.addWidget(self.chat_input)

        send_button = QPushButton("Ask")
        send_button.clicked.connect(self.chatbot_response)
        layout.addWidget(send_button)

        tab.setLayout(layout)
        return tab

    def chatbot_response(self):
        user_text = self.chat_input.toPlainText().strip()
        if not user_text:
            return

        self.chat_display.append(f"You: {user_text}")
        user_text_lower = user_text.lower()

        reply = None

        import os
        from core.alert_notifier import load_env_file
        env_values = load_env_file()
        groq_api_key = os.getenv("GROQ_API_KEY") or env_values.get("GROQ_API_KEY", "")

        if groq_api_key:
            self.chat_display.append("HashGuard Bot: Thinking...")
            from PyQt5.QtWidgets import QApplication
            QApplication.processEvents()

            import urllib.request
            import json

            url = "https://api.groq.com/openai/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {groq_api_key}",
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            }
            messages = [
                {"role": "system", "content": self.chatbot_base_prompt},
                {"role": "user", "content": user_text}
            ]
            data = {
                "model": "meta-llama/llama-4-scout-17b-16e-instruct",
                "messages": messages,
                "temperature": 0.7
            }

            try:
                req = urllib.request.Request(url, data=json.dumps(data).encode("utf-8"), headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=15) as response:
                    result = json.loads(response.read().decode("utf-8"))
                    reply = result["choices"][0]["message"]["content"]
            except Exception as e:
                print(f"Groq API Error: {e}. Falling back to standard rules.")
                reply = None

            # Remove 'Thinking...' line
            text_cursor = self.chat_display.textCursor()
            text_cursor.movePosition(text_cursor.End)
            text_cursor.select(text_cursor.BlockUnderCursor)
            text_cursor.removeSelectedText()
            text_cursor.deletePreviousChar()

        if not reply:
            if not self.is_hashguard_query(user_text_lower):
                reply = (
                    "I only answer questions about the HashGuard project. Ask about the "
                    "simulation lab, SAM/SYSTEM handling, event logs, detections, chatbot, "
                    "or other HashGuard features."
                )
            elif "base prompt" in user_text_lower or "prompt" in user_text_lower:
                reply = self.chatbot_base_prompt
            elif "4624" in user_text:
                reply = "Event ID 4624 = Successful login."
            elif "sam" in user_text_lower:
                reply = "SAM stores password hashes. Unauthorized access is suspicious."
            elif "system" in user_text_lower:
                reply = "SYSTEM is paired with SAM in the simulation because it is needed for the credential-dump workflow."
            elif "usb" in user_text_lower:
                reply = "In HashGuard, USB insertion changes lab state and copying SAM/SYSTEM to USB triggers a HIGH risk alert."
            elif "kali" in user_text_lower or "command" in user_text_lower:
                reply = "The Kali panel is simulation-only. Supported commands are help, describe, cls, secretsdump, cupp, hashcat, evil-winrm, and pth-login."
            elif "pass the hash" in user_text_lower or "pth" in user_text_lower:
                reply = "Pass-the-Hash uses stolen hashes to authenticate without password."
            elif "event log" in user_text_lower or "credential" in user_text_lower or "4625" in user_text_lower:
                reply = "The Credential Logs tab summarizes suspicious Windows security events and their mapped risk levels."
            elif "hash" in user_text_lower or "integrity" in user_text_lower or "tamper" in user_text_lower:
                reply = "The File Integrity tab creates a SHA-256 baseline and compares later scans to detect tampering."
            else:
                reply = (
                    "I can explain HashGuard features such as file integrity monitoring, "
                    "credential log detection, USB exfiltration simulation, and the Kali lab workflow."
                )

        self.chat_display.append(f"HashGuard Bot: {reply}")
        self.chat_input.clear()

    def is_hashguard_query(self, user_text_lower):
        project_terms = [
            "hashguard", "sam", "system", "ntlm", "usb", "event", "log",
            "credential", "forensic", "integrity", "tamper", "kali",
            "secretsdump", "cupp", "hashcat", "evil-winrm", "pth-login",
            "pass-the-hash", "simulation", "chatbot", "pyqt", "4624", "4625",
            "baseline", "detection", "alert", "windows"
        ]
        return any(term in user_text_lower for term in project_terms)
    # ---------------- Select Folder ----------------
    def select_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder")
        if folder:
            self.selected_folder = folder

    def load_baseline_hashes(self, baseline_file="baseline_hashes.json"):
        if not os.path.exists(baseline_file):
            self.baseline_hash_map = {}
            self.lab_state["baseline_created"] = False
            return

        with open(baseline_file, "r", encoding="utf-8") as baseline_handle:
            baseline_data = json.load(baseline_handle)

        self.baseline_hash_map = {
            file_hash: path
            for path, file_hash in baseline_data.items()
        }
        self.lab_state["baseline_created"] = bool(baseline_data)
        self.lab_state["baseline_files"] = list(baseline_data.keys())

    # ---------------- Create Baseline ----------------
    def create_baseline_ui(self):
        if not self.selected_folder:
            return

        count = create_baseline(self.selected_folder)
        baseline_files = []
        for root, _, files in os.walk(self.selected_folder):
            for name in files:
                baseline_files.append(os.path.join(root, name))

        self.lab_state["baseline_created"] = count > 0
        self.lab_state["baseline_files"] = baseline_files
        self.load_baseline_hashes()

        self.hash_table.setRowCount(0)
        self.hash_table.insertRow(0)
        self.hash_table.setItem(0, 0, QTableWidgetItem("Baseline Created"))
        self.hash_table.setItem(0, 1, QTableWidgetItem(f"{count} files hashed"))
        self.sim_output.append(
            f"INFO -> Baseline created for {count} files in {self.selected_folder}\n"
        )
        self.evaluate_usb_exfiltration_alert()

    # ---------------- Scan for Tampering ----------------
    def scan_tampering_ui(self):
        if not self.selected_folder:
            return

        results = check_tampering(self.selected_folder)

        self.hash_table.setRowCount(0)

        for row_number, (path, status) in enumerate(results):
            self.hash_table.insertRow(row_number)
            self.hash_table.setItem(row_number, 0, QTableWidgetItem(path))
            self.hash_table.setItem(row_number, 1, QTableWidgetItem(status))

    def closeEvent(self, event):
        if self.log_refresh_timer:
            self.log_refresh_timer.stop()

        if self.real_usb_poll_timer:
            self.real_usb_poll_timer.stop()

        if self.usb_monitor:
            self.usb_monitor.stop()

        super().closeEvent(event)


# ---------------- Run App ----------------
if __name__ == "__main__":
    
    app = QApplication(sys.argv)
    window = HashGuard()
    window.show()
    sys.exit(app.exec_())
    

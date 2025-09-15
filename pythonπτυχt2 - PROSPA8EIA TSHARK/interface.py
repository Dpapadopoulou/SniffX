import json
import os
import re
from PyQt5.QtGui import QIcon, QColor
from PyQt5.QtWidgets import (QMainWindow, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget, QHeaderView,
                             QLabel, QLineEdit, QPushButton, QHBoxLayout, QTextEdit, QGroupBox, QMessageBox, QAction,
                             QComboBox, QFileDialog, QToolBar)
from scapy.layers.inet import IP, TCP, UDP
from scapy.utils import rdpcap, wrpcap, hexdump
from menu import create_menu
from packet_sniffer import all_packets, start_sniffing, stop_sniffing, packet_signal, update_table, \
    read_suricata_alerts, gui_alert_log, handle_tshark_packet, start_tshark_sniffing, tshark_signal
from stats import StatisticsDialog
from packet_sniffer import alert_badge_signal
import suricata as suri
from PyQt5.QtCore import QCoreApplication
from packet_sniffer import reading_suricata
import packet_sniffer as ps


class MainWindow(QMainWindow):
    def __init__(self, project_name=None, project_path=None):
        super().__init__()
        self.sniffing = False
        self.project_name = project_name  # Όνομα αρχείου
        self.current_pcap_file = project_path  # PATH αρχείου
        self.init_ui()
        self.setWindowTitle(f"SniffX - {os.path.basename(project_path)}")  # όνομα προγράμματος+Όνομα αρχείου=Τίτλος

        self.captured_packets = []

        self.filtered_packets = []
        self.showing_filtered = False

        self.suricata_process = None
        self.latest_alert_msg = None
        self.init_alert_badge()
        self.suricata_active = False

        alert_badge_signal.update_badge.connect(self.update_alert_badge)

    def init_ui(self):
        self.setWindowTitle("SniffX")
        self.setWindowIcon(QIcon("icons/sniffx_logo.png"))
        self.setGeometry(100, 100, 1200, 600)

        menubar = create_menu(self)
        self.setMenuBar(menubar)

        main_layout = QVBoxLayout()

        # Πίνακας πακέτων
        self.packet_table = QTableWidget(0, 6, self)

        packet_signal.packet_received.connect(
            lambda ts, src, dst, proto, length, info, is_alert: update_table(
                self.packet_table, ts, src, dst, proto, length, info, is_alert
            )
        )

        self.packet_table.setHorizontalHeaderLabels([
            "Time", "Source", "Destination", "Protocol", "Length", "Info"
        ])
        self.packet_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.packet_table.setSelectionBehavior(QTableWidget.SelectRows)

        # Λεπτομέρειες πακέτου
        self.detail_text = QTextEdit(self)
        self.detail_text.setReadOnly(True)
        self.detail_text.setMinimumWidth(500)

        # HEX
        self.raw_data_text = QTextEdit(self)
        self.raw_data_text.setReadOnly(True)
        self.raw_data_text.setStyleSheet("background-color: #E0E0E0; color: #1F62C7; font-family: Monospace;")
        self.raw_data_text.setPlaceholderText("Raw packet data (HEX) will be displayed here...")
        self.raw_data_text.setMinimumWidth(500)

        # Δημιουργία πλαισίων σαν πίνακες
        bottom_layout = QHBoxLayout()
        bottom_layout.addWidget(self.detail_text)  # πακέτα
        bottom_layout.addWidget(self.raw_data_text)  # Hex

        # Φίλτρα
        filter_group = QGroupBox("Filters")
        filter_layout = QHBoxLayout()

        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Enter filter expression (e.g., 'protocol:TCP AND length:>100')")

        apply_filter_button = QPushButton("Apply Filter")
        apply_filter_button.clicked.connect(self.apply_filter)

        clear_filter_button = QPushButton("Clear Filter")
        clear_filter_button.clicked.connect(self.clear_filter)

        filter_layout.addWidget(self.filter_input)
        filter_layout.addWidget(apply_filter_button)
        filter_layout.addWidget(clear_filter_button)

        filter_group.setLayout(filter_layout)

        main_layout.addWidget(filter_group)
        main_layout.addWidget(self.packet_table)
        main_layout.addLayout(bottom_layout)

        # Επιλογή interface
        self.interface_selector = QComboBox()
        self.interface_selector.addItems(["Wi-Fi", "Ethernet", "Loopback"])

        main_layout.addWidget(QLabel("Select Interface:"))
        main_layout.addWidget(self.interface_selector)

        central_widget = QWidget()
        central_widget.setLayout(main_layout)
        self.setCentralWidget(central_widget)

        self.packet_table.cellClicked.connect(self.on_packet_select)
        self.create_toolbar()


        ps.start_ui_pump(self.packet_table, interval_ms=50, max_rows_per_tick=100)

    # Δημιουργία toolbar
    def create_toolbar(self):
        toolbar = QToolBar("Main Toolbar")
        self.addToolBar(toolbar)

        start_action = QAction(QIcon("icons/start.png"), "Start", self)
        start_action.triggered.connect(self.start_sniffing)
        toolbar.addAction(start_action)

        stop_action = QAction(QIcon("icons/stop.png"), "Stop", self)
        stop_action.triggered.connect(self.stop_sniffing)
        toolbar.addAction(stop_action)

        clear_action = QAction(QIcon("icons/clear.png"), "Clear", self)
        clear_action.triggered.connect(self.clear_sniffed_packets)
        toolbar.addAction(clear_action)

        save_action = QAction(QIcon("icons/save.png"), "Save", self)
        save_action.triggered.connect(self.save_session)
        toolbar.addAction(save_action)

    # Έναρξη του sniffing
    def start_sniffing(self, main_window=None):
        if not self.sniffing:
            self.sniffing = True
            selected_interface = self.interface_selector.currentText()

            if selected_interface == "ALL":
                QMessageBox.warning(self, "Warning", "Please select a specific network interface!")
                return

            try:
                packet_signal.packet_received.disconnect()
            except Exception:
                pass

            packet_signal.packet_received.connect(
                lambda ts, src, dst, proto, length, info, is_alert: update_table(
                    self.packet_table, ts, src, dst, proto, length, info, is_alert
                )
            )

            # SCAPY
            start_sniffing(self.packet_table, selected_interface)

            # TSHARK
            try:
                tshark_signal.tshark_packet_received.disconnect()
            except Exception:
                pass

            tshark_signal.tshark_packet_received.connect(
                lambda pkt: handle_tshark_packet(pkt, self.packet_table)
            )

            start_tshark_sniffing(selected_interface)

            # SURICATA
            if self.suricata_active:
                read_suricata_alerts(self.packet_table, main_window)

            QMessageBox.information(self, "Start Sniffing", f"Sniffing started on {selected_interface}")

    # Διακοπή sniffing
    def stop_sniffing(self):
        if self.sniffing:
            self.sniffing = False
            stop_sniffing()
            QMessageBox.information(self, "Stop Sniffing", "Packet sniffing stopped!")

    def rebuild_table_from_records(table, records):
        table.setSortingEnabled(False)
        table.setUpdatesEnabled(False)
        table.setRowCount(0)

        for rec in records:
            # ΠΑΝΤΑ προσπαθούμε 8-άδα, αλλιώς πέφτουμε κομψά σε 7-άδα από παλιά sessions
            try:
                pkt, ts, src, dst, proto, length, info, is_alert = rec
            except ValueError:
                pkt, ts, src, dst, proto, length, info = rec
                is_alert = False

            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QTableWidgetItem(str(ts)))
            table.setItem(row, 1, QTableWidgetItem(str(src)))
            table.setItem(row, 2, QTableWidgetItem(str(dst)))
            table.setItem(row, 3, QTableWidgetItem(str(proto)))
            table.setItem(row, 4, QTableWidgetItem(str(length)))
            table.setItem(row, 5, QTableWidgetItem(str(info)))

            if is_alert:
                for col in range(6):
                    it = table.item(row, col)
                    if it:
                        it.setBackground(QColor("red"))
                        it.setForeground(QColor("white"))
                        f = it.font();
                        f.setBold(True);
                        it.setFont(f)

        table.setUpdatesEnabled(True)
        table.setSortingEnabled(True)

    # Καθαρισμός του πίνακα από πακέτα
    def clear_sniffed_packets(self):
        """Καθαρίζει όλα τα πακέτα και ενημερώνει το StatisticsDialog."""
        self.packet_table.setRowCount(0)
        all_packets.clear()
        gui_alert_log.clear()

        # Ανανέωση στατιστικών
        if hasattr(self, "statistics_dialog") and self.statistics_dialog.isVisible():
            self.statistics_dialog.update_statistics(all_packets)

        QMessageBox.information(self, "Packets Cleared", "All packets have been removed.")

    # Επιλογή πακέτου και εμφάνιση των λεπτομερειών
    def on_packet_select(self, row, column):
        packets_source = self.filtered_packets if self.showing_filtered else all_packets

        if row >= len(packets_source):
            return

        packet, timestamp, src_ip, dst_ip, proto, length, info, is_alert = packets_source[row]

        # Λεπτομέρειες πακέτου
        details = (
            f"Packet Details:\n"
            f"Time: {timestamp}\n"
            f"Source: {src_ip}\n"
            f"Destination: {dst_ip}\n"
            f"Protocol: {proto}\n"
            f"Length: {length}\n"
            f"Info: {info}"
        )
        self.detail_text.setText(details)

        # HEX
        try:
            if isinstance(packet, dict):
                self.raw_data_text.setText("Raw data (hex) not available for TShark packets.")
            else:
                hex_dump = hexdump(packet, dump=True)
                self.raw_data_text.setText(hex_dump)
        except Exception as e:
            self.raw_data_text.setText(f"Error parsing packet: {e}")

    # Εφαρμογή φίλτρου
    def apply_filter(self):
        filter_text = self.filter_input.text().strip()

        if not filter_text:
            QMessageBox.warning(self, "Filter", "Please enter a valid filter expression.")
            return

        try:
            filtered_packets = []
            valid_fields = {"protocol", "length", "src_ip", "dst_ip"}

            conditions = []
            pattern = r'(\w+):([\w.]+)|(\w+)=([\d]+)'
            matches = re.findall(pattern, filter_text)

            for match in matches:
                key = match[0] if match[0] else match[2]
                value = match[1] if match[1] else match[3]

                key = key.lower()

                if key not in valid_fields:
                    QMessageBox.warning(self, "Filter Error", f"Unknown field: {key}")
                    return

                if value.isdigit():
                    value = int(value)

                conditions.append((key, value))

            print(f"Filter Conditions: {conditions}")

            for packet_data in all_packets:

                packet, timestamp, src_ip, dst_ip, proto, length, info, is_alert = packet_data

                print(f"Packet Protocol BEFORE Processing: {proto}")

                proto_clean = proto.split()[0].strip().upper()

                print(f"Processed Protocol: {proto_clean}")

                packet_dict = {
                    "protocol": proto_clean,
                    "length": length,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip
                }

                print(f"Checking Packet: {packet_dict}")

                if all(str(packet_dict.get(key)).upper() == str(value).upper() for key, value in conditions):
                    print(f"MATCHED PACKET: {packet_dict}")
                    filtered_packets.append(packet_data)

            self.packet_table.setRowCount(0)

            for packet_data in filtered_packets:
                row_position = self.packet_table.rowCount()
                self.packet_table.insertRow(row_position)
                for col, data in enumerate(packet_data[1:]):
                    self.packet_table.setItem(row_position, col, QTableWidgetItem(str(data)))

            self.filtered_packets = filtered_packets
            self.showing_filtered = True

            QMessageBox.information(self, "Filter Applied", f"Filtered {len(filtered_packets)} packets.")

        except Exception as e:
            QMessageBox.critical(self, "Filter Error", f"Invalid filter expression: {e}")

    # Διαγραφή φίλτρου
    def clear_filter(self):
        self.filter_input.clear()
        self.packet_table.setRowCount(0)

        for packet_data in all_packets:  # Επαναφορά πακέτων στον πίνακα
            row_position = self.packet_table.rowCount()
            self.packet_table.insertRow(row_position)
            for col, data in enumerate(packet_data[1:]):
                self.packet_table.setItem(row_position, col, QTableWidgetItem(str(data)))

        self.filtered_packets = []
        self.showing_filtered = False

        QMessageBox.information(self, "Filter Cleared", "Filter has been removed.")

    # Αποθήκευση
    def save_session(self):
        if not self.current_pcap_file:
            QMessageBox.warning(self, "Warning", "No file selected! Please create or open a file first.")
            return

        if len(all_packets) == 0:
            QMessageBox.warning(self, "Warning", "No packets captured. Nothing to save.")
            return

        try:
            packets_to_save = [pkt[0] for pkt in all_packets]
            wrpcap(self.current_pcap_file, packets_to_save)

            session_data = []
            for pkt, ts, src, dst, proto, length, info, is_alert in all_packets:
                session_data.append({
                    "timestamp": ts,
                    "src_ip": src,
                    "dst_ip": dst,
                    "protocol": proto,
                    "length": length,
                    "info": info,
                    "is_alert": is_alert
                })

            json_path = self.current_pcap_file + ".snfx.json"
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump(session_data, f, indent=2)

            QMessageBox.information(self, "Success", f"Session saved to:\n{self.current_pcap_file}\n{json_path}")

        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not save session: {e}")

    # Άνοιγμα υπάρχοντος αρχείου
    def open_pcap_file(self, file_path):
        if not self.prompt_save_before_closing():
            return

        file_path, _ = QFileDialog.getOpenFileName(self, "Open PCAP File", "", "PCAP Files (*.pcap *.pcapng)")
        if file_path:
            self.current_pcap_file = file_path
            self.load_pcap_file(file_path)

        try:
            if not file_path:
                QMessageBox.warning(self, "Warning", "No file selected!")
                return

            print(f"Trying to load PCAP file: {file_path}")

            packets = rdpcap(file_path)

            if not packets:
                QMessageBox.warning(self, "Warning", "The selected PCAP file contains no packets.")
                return

            print(f"Loaded {len(packets)} packets from {file_path}")

            self.packet_table.setRowCount(0)
            self.captured_packets = list(packets)
            all_packets.clear()

            for i, packet in enumerate(packets):
                timestamp = f"{packet.time:.6f} sec"
                src_ip = packet[IP].src if packet.haslayer(IP) else "N/A"
                dst_ip = packet[IP].dst if packet.haslayer(IP) else "N/A"
                proto = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "Other"
                length = len(packet)

                print(f"Adding packet to table: {timestamp} {src_ip} -> {dst_ip} {proto} {length}")

                row_position = self.packet_table.rowCount()
                self.packet_table.insertRow(row_position)
                self.packet_table.setItem(row_position, 0, QTableWidgetItem(timestamp))
                self.packet_table.setItem(row_position, 1, QTableWidgetItem(src_ip))
                self.packet_table.setItem(row_position, 2, QTableWidgetItem(dst_ip))
                self.packet_table.setItem(row_position, 3, QTableWidgetItem(proto))
                self.packet_table.setItem(row_position, 4, QTableWidgetItem(str(length)))
                self.packet_table.setItem(row_position, 5, QTableWidgetItem(packet.summary()))

                all_packets.append((packet, timestamp, src_ip, dst_ip, proto, length, packet.summary()))

            print(f"Successfully loaded {self.packet_table.rowCount()} packets into the table!")
            QMessageBox.information(self, "Success", f"Loaded {len(packets)} packets!")

        except FileNotFoundError:
            QMessageBox.critical(self, "Error", "File not found. Please check the file path.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not open file: {e}")

    # Δημιουργία νέου αρχείου
    def new_file(self):
        if not self.prompt_save_before_closing():
            return

        file_path, _ = QFileDialog.getSaveFileName(self, "Create New PCAP File", "", "PCAP Files (*.pcap)")

        if file_path:
            self.current_pcap_file = file_path
            self.captured_packets = []  # Καθαρισμός παλιών δεδομένων

            try:
                wrpcap(file_path, [])

                QMessageBox.information(self, "Success", f"New empty file created: {file_path}")

                if hasattr(self.parent(), "set_active_project"):
                    self.parent().set_active_project("New Project", file_path)

                if hasattr(self.parent(), "update_window_title"):
                    self.parent().update_window_title()

                self.load_pcap_file(file_path)
                self.setWindowTitle(f"SniffX - {os.path.basename(file_path)}")

            except Exception as e:
                QMessageBox.critical(self, "Error", f"Could not create file: {e}")

    # Εμφάνιση στατιστικών
    def show_packet_statistics(self):
        if not all_packets:
            QMessageBox.information(self, "No Packets", "No packets have been captured yet.")
            return

        if not hasattr(self, "statistics_dialog") or not self.statistics_dialog.isVisible():
            self.statistics_dialog = StatisticsDialog(self, all_packets)
            self.statistics_dialog.show()
        else:
            self.statistics_dialog.update_statistics(all_packets)

    # Φόρτωση των δεδομένων κατά το άνοιγμα αρχείου
    def load_pcap_file(self, file_path):
        try:
            if not file_path:
                QMessageBox.warning(self, "Warning", "No file selected!")
                return

            print(f"Loading PCAP: {file_path}")
            packets = rdpcap(file_path)

            if not packets:
                QMessageBox.warning(self, "Warning", "The selected PCAP file contains no packets.")
                return

            json_path = file_path + ".snfx.json"
            session_data = []

            if os.path.exists(json_path):
                try:
                    with open(json_path, "r", encoding="utf-8") as f:
                        session_data = json.load(f)
                    print(f"Loaded metadata from {json_path}")
                except Exception as e:
                    print(f"Failed to load metadata: {e}")

            self.packet_table.setRowCount(0)
            all_packets.clear()
            gui_alert_log.clear()

            for i, packet in enumerate(packets):
                metadata = session_data[i] if i < len(session_data) else {}

                timestamp = metadata.get("timestamp", f"{packet.time:.6f} sec")
                src_ip = metadata.get("src_ip", packet[IP].src if packet.haslayer(IP) else "N/A")
                dst_ip = metadata.get("dst_ip", packet[IP].dst if packet.haslayer(IP) else "N/A")
                proto = metadata.get("protocol", "TCP" if packet.haslayer(TCP)
                else "UDP" if packet.haslayer(UDP)
                else "Other")
                length = metadata.get("length", len(packet))
                info = metadata.get("info", packet.summary())
                is_alert = metadata.get("is_alert", False)

                row_position = self.packet_table.rowCount()
                self.packet_table.insertRow(row_position)
                self.packet_table.setItem(row_position, 0, QTableWidgetItem(timestamp))
                self.packet_table.setItem(row_position, 1, QTableWidgetItem(src_ip))
                self.packet_table.setItem(row_position, 2, QTableWidgetItem(dst_ip))
                self.packet_table.setItem(row_position, 3, QTableWidgetItem(proto))
                self.packet_table.setItem(row_position, 4, QTableWidgetItem(str(length)))
                item = QTableWidgetItem(info)
                self.packet_table.setItem(row_position, 5, item)

                if is_alert:
                    for col in range(6):
                        item = self.packet_table.item(row_position, col)
                        if item:
                            item.setBackground(QColor("red"))
                            item.setForeground(QColor("white"))
                            font = item.font()
                            font.setBold(True)
                            item.setFont(font)

                    gui_alert_log.append({
                        "timestamp": float(timestamp.split()[0]) if "sec" in timestamp else timestamp,
                        "src_ip": src_ip,
                        "dest_ip": dst_ip,
                        "message": info,
                        "sid": metadata.get("sid", None)
                    })

                all_packets.append((packet, timestamp, src_ip, dst_ip, proto, length, info, is_alert))

            if gui_alert_log:
                alert_badge_signal.update_badge.emit("⚠️Alerts from session!")

            QMessageBox.information(self, "Success", f"Loaded {len(packets)} packets from file.")
            self.setWindowTitle(f"SniffX - {os.path.basename(file_path)}")

        except FileNotFoundError:
            QMessageBox.critical(self, "Error", "File not found. Please check the file path.")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not load file: {e}")

    # Μήνυμα αποθήκευσης πριν κλείσει το παράθυρο
    def prompt_save_before_closing(self):
        if not self.current_pcap_file or len(all_packets) == 0:
            return True

        reply = QMessageBox.question(
            self, "Save Changes?",
            "Do you want to save changes before proceeding?",
            QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
            QMessageBox.Cancel
        )

        if reply == QMessageBox.Yes:
            self.save_session()
            return True
        elif reply == QMessageBox.No:
            return True
        else:
            return False

    # Κλείσιμο project
    def closeEvent(self, event):
        try:
            if self.current_pcap_file and all_packets and len(all_packets) > 0:
                reply = QMessageBox.question(self, "Save before closing?",
                                             "Do you want to save the current session before closing?",
                                             QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
                                             QMessageBox.Cancel)

                if reply == QMessageBox.Yes:
                    self.save_session()
                    event.accept()
                elif reply == QMessageBox.No:
                    event.accept()
                else:
                    event.ignore()
            else:
                event.accept()
        except Exception as e:
            print(f"Error in closeEvent: {e}")
            event.accept()

    # Εκκίνηση Suricata
    def start_suricata(self):
        iface = self.interface_selector.currentText()
        if iface == "ALL":
            QMessageBox.warning(self, "Warning", "Select a specific network interface!")
            return

        self.suricata_active = True
        try:
            # ΜΗΝ ξανακαλείς εδώ read_suricata_alerts – το καλεί ήδη το suri.start_suricata
            suri.start_suricata(iface, self.packet_table)
            QMessageBox.information(self, "Suricata", "Suricata started successfully!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to start Suricata: {e}")

    # Διακοπή Suricata
    def stop_suricata(self):
        self.suricata_active = False
        ps.reading_suricata = False
        try:
            suri.stop_suricata()
            QMessageBox.information(self, "Suricata", "Suricata monitoring stopped.")
        except Exception as e:
            print(f"Error calling suricata.stop_suricata(): {e}")

    # Ειδοποίηση για alert
    def init_alert_badge(self):
        self.alert_badge = QPushButton("!")
        self.alert_badge.setFixedSize(20, 20)
        self.alert_badge.setToolTip("View latest Suricata alert")
        self.alert_badge.setStyleSheet("""
            QPushButton {
                background-color: gray;
                color: white;
                border-radius: 10px;
                font-weight: bold;
                font-size: 11px;
            }
        """)
        self.alert_badge.clicked.connect(self.show_latest_alert)

        badge_layout = QHBoxLayout()
        badge_layout.addStretch()
        badge_layout.addWidget(self.alert_badge)
        self.centralWidget().layout().insertLayout(0, badge_layout)

    # Εμφάνιση του τελευταίου alert όταν πατάω την κόκκινη ειδοποίηση
    def show_latest_alert(self):
        if self.latest_alert_msg:
            QMessageBox.warning(self, "Suricata Alert", self.latest_alert_msg)
            self.alert_badge.setStyleSheet("""
            
                QPushButton {
                    background-color: gray;
                    color: white;
                    border-radius: 10px;
                    font-weight: bold;
                    font-size: 11px;
                }
            """)

    # Ενημέρωση της ειδοποίησης
    def update_alert_badge(self, alert_msg):
        self.latest_alert_msg = alert_msg
        self.alert_badge.setStyleSheet("""
            QPushButton {
                background-color: red;
                color: white;
                border-radius: 10px;
                font-weight: bold;
                font-size: 11px;
            }
        """)



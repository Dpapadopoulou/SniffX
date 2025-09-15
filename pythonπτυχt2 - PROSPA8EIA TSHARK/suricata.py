
import json

from PyQt5.QtWidgets import QMessageBox, QDialog, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem, QPushButton

from packet_sniffer import read_suricata_alerts, pending_alerts, seen_popup_keys


suricata_alerts_file = "suricata_live_alerts.json"

suricata_process = None
EVE_PATH = r"C:\Program Files\Suricata\log\eve.json"
SURICATA_EXE  = r"C:\Program Files\Suricata\suricata.exe"
SURICATA_CONF = r"C:\Program Files\Suricata\suricata.yaml"
SURICATA_LOGD = r"C:\Program Files\Suricata\log"
import os, subprocess
from PyQt5.QtWidgets import QMessageBox
from packet_sniffer import INTERFACE_MAPPING, read_suricata_alerts, reading_suricata

suricata_process = None

EVE_PATH      = r"C:\Program Files\Suricata\log\eve.json"
SURICATA_EXE  = r"C:\Program Files\Suricata\suricata.exe"
SURICATA_CONF = r"C:\Program Files\Suricata\suricata.yaml"
SURICATA_LOGD = r"C:\Program Files\Suricata\log"

def start_suricata(ui_iface_name, packet_table):

    global suricata_process

    if suricata_process:
        QMessageBox.warning(None, "Suricata", "Suricata is already running.")
        return

    # καθάρισε παλιό eve.json
    try:
        if os.path.exists(EVE_PATH):
            os.remove(EVE_PATH)
    except Exception:
        pass

    real_iface = INTERFACE_MAPPING.get(ui_iface_name, ui_iface_name)

    cmd = [
        SURICATA_EXE,
        "-c", SURICATA_CONF,
        "-i", real_iface,
        "-l", SURICATA_LOGD,
        "-k", "none",
        "--runmode", "workers"
    ]
    try:
        print("[SURICATA CMD]", " ".join(cmd))
        suricata_process = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        QMessageBox.information(None, "Suricata Started",
                                f"Suricata running on {ui_iface_name} ({real_iface}).")


        read_suricata_alerts(packet_table, None)

    except Exception as e:
        QMessageBox.critical(None, "Error", f"Failed to start Suricata: {e}")

def stop_suricata():

    global suricata_process, reading_suricata
    if suricata_process:
        suricata_process.terminate()
        suricata_process = None
        QMessageBox.information(None, "Suricata Stopped", "Suricata has been stopped.")
    else:
        QMessageBox.warning(None, "Suricata", "Suricata is not running.")
    reading_suricata = False


reading_suricata = False
pending_alerts.clear()



def monitor_suricata_alerts():

    while suricata_process:
        if os.path.exists(suricata_alerts_file):
            with open(suricata_alerts_file, "r") as f:
                try:
                    alerts = json.load(f)
                    if alerts:
                        SuricataLiveAlertsDialog(alerts).exec_()
                        os.remove(suricata_alerts_file)
                except json.JSONDecodeError:
                    pass

class SuricataLiveAlertsDialog(QDialog):
    def __init__(self, alerts):
        super().__init__()
        self.setWindowTitle("Real-Time Suricata Alerts")
        self.setGeometry(200, 200, 800, 500)

        layout = QVBoxLayout()

        title = QLabel("Live Detected Intrusions")
        layout.addWidget(title)

        self.table = QTableWidget(self)
        self.table.setColumnCount(3)
        self.table.setHorizontalHeaderLabels(["Time", "Source IP", "Alert Message"])
        self.table.setRowCount(len(alerts))

        for row, alert in enumerate(alerts):
            timestamp = alert.get("timestamp", "N/A")
            src_ip = alert.get("src_ip", "N/A")
            msg = alert.get("alert", {}).get("signature", "N/A")

            self.table.setItem(row, 0, QTableWidgetItem(timestamp))
            self.table.setItem(row, 1, QTableWidgetItem(src_ip))
            self.table.setItem(row, 2, QTableWidgetItem(msg))

        layout.addWidget(self.table)

        close_button = QPushButton("Close")
        close_button.clicked.connect(self.close)
        layout.addWidget(close_button)

        self.setLayout(layout)

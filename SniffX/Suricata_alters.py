from PyQt5.QtWidgets import QDialog, QVBoxLayout, QTableWidget, QTableWidgetItem, QHeaderView

#  Καρτέλα με πίνακα alert
class AlertLogDialog(QDialog):
    def __init__(self, alerts, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Suricata Alert Log")
        self.setMinimumSize(700, 400)

        layout = QVBoxLayout()
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Source", "Destination", "Message"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.table)
        self.setLayout(layout)

        self.load_alerts(alerts)

    def load_alerts(self, alerts):
        self.table.setRowCount(0)
        for alert in alerts:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(f"{alert['timestamp']:.2f}"))
            self.table.setItem(row, 1, QTableWidgetItem(alert['src_ip']))
            self.table.setItem(row, 2, QTableWidgetItem(alert['dest_ip']))
            self.table.setItem(row, 3, QTableWidgetItem(alert['message']))

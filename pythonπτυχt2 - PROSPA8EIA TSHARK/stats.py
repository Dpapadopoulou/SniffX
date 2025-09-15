import csv
from PyQt5.QtWidgets import (
    QDialog, QVBoxLayout, QLabel, QTableWidget, QTableWidgetItem,
    QHeaderView, QPushButton, QFileDialog, QMessageBox, QHBoxLayout
)
from matplotlib.backends.backend_qt5agg import FigureCanvasQTAgg as FigureCanvas
from matplotlib.figure import Figure
from collections import Counter
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import os

class StatisticsDialog(QDialog):
    def __init__(self, parent, packet_data):
        super().__init__(parent)
        self.setWindowTitle("Packet Statistics")
        self.setGeometry(200, 200, 800, 600)

        self.packet_data = packet_data

        layout = QVBoxLayout()

        self.summary_label = QLabel("Summary Statistics")
        layout.addWidget(self.summary_label)

        self.stats_table = QTableWidget(self)
        self.stats_table.setColumnCount(2)
        self.stats_table.setHorizontalHeaderLabels(["Protocol", "Count"])
        self.stats_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.stats_table)

        self.figure = Figure()
        self.canvas = FigureCanvas(self.figure)
        layout.addWidget(self.canvas)

        self.setLayout(layout)
        self.update_statistics(self.packet_data)

    # Ενημέρωση στατιστικών
    def update_statistics(self, packet_data):
        self.packet_data = packet_data
        self.populate_statistics(self.packet_data)
        self.plot_statistics()

    # Συγκέντρωση και εμφάνιση στατιστικών
    def populate_statistics(self, packet_data):
        protocol_counts = Counter([packet[4] for packet in packet_data])
        total_packets = len(packet_data)
        avg_length = sum(packet[5] for packet in packet_data) / total_packets if total_packets > 0 else 0

        if total_packets == 0:
            self.summary_label.setText("No packets captured.")
            self.stats_table.setRowCount(0)
            self.figure.clear()
            self.canvas.draw()
            return

        summary = (
            f"Total Packets: {total_packets}\n"
            f"Average Packet Length: {avg_length:.2f} bytes\n"
        )
        self.summary_label.setText(summary)

        self.stats_table.setRowCount(len(protocol_counts))
        for row, (proto, count) in enumerate(protocol_counts.items()):
            self.stats_table.setItem(row, 0, QTableWidgetItem(proto))
            self.stats_table.setItem(row, 1, QTableWidgetItem(str(count)))

    # Δημιουργία γραφημάτων
    def plot_statistics(self):
        if not self.packet_data:
            self.figure.clear()
            self.canvas.draw()
            return

        protocol_counts = Counter([packet[4] for packet in self.packet_data])

        self.figure.clear()
        ax1 = self.figure.add_subplot(121)
        ax1.pie(protocol_counts.values(), labels=protocol_counts.keys(), autopct='%1.1f%%', startangle=140)
        ax1.set_title("Protocol Distribution")

        ax2 = self.figure.add_subplot(122)
        ax2.bar(protocol_counts.keys(), protocol_counts.values())
        ax2.set_title("Packet Count per Protocol")
        ax2.set_xlabel("Protocol")
        ax2.set_ylabel("Count")

        self.canvas.draw()

    # Εξαγωγή σε CSV
    def export_to_csv(self, packet_data):
        path, _ = QFileDialog.getSaveFileName(self, "Export Statistics", "", "CSV Files (*.csv)")
        if not path:
            return

        try:
            with open(path, mode='w', newline='') as file:
                writer = csv.writer(file)
                writer.writerow(["Protocol", "Count"])
                protocol_counts = Counter([packet[4] for packet in packet_data])
                for proto, count in protocol_counts.items():
                    writer.writerow([proto, count])
            QMessageBox.information(self, "Success", "Statistics exported successfully!")
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Could not export statistics: {e}")

    # Εξαγωγή σε PDF
    def export_to_pdf(self, packet_data):
        path, _ = QFileDialog.getSaveFileName(self, "Save PDF", "", "PDF Files (*.pdf)")
        if not path:
            return

        try:
            # Αποθήκευση των γραφημάτων ως εικόνες
            protocol_counts = Counter([packet[4] for packet in packet_data])
            pie_chart_path = "pie_chart.png"
            bar_chart_path = "bar_chart.png"

            # Δημιουργία γραφήματος πίτας
            fig1 = Figure()
            ax1 = fig1.add_subplot(111)
            ax1.pie(protocol_counts.values(), labels=protocol_counts.keys(), autopct='%1.1f%%', startangle=140)
            fig1.savefig(pie_chart_path)

            # Δημιουργία γραφήματος ράβδων
            fig2 = Figure()
            ax2 = fig2.add_subplot(111)
            ax2.bar(protocol_counts.keys(), protocol_counts.values())
            fig2.savefig(bar_chart_path)

            # Δημιουργία PDF
            pdf = canvas.Canvas(path, pagesize=letter)
            pdf.setFont("Helvetica-Bold", 16)
            pdf.drawString(50, 750, "Packet Statistics")
            pdf.setFont("Helvetica", 12)

            y_position = 700
            pdf.drawString(50, y_position, "Protocol")
            pdf.drawString(200, y_position, "Count")
            pdf.line(50, y_position - 5, 300, y_position - 5)
            y_position -= 20

            for row in range(self.stats_table.rowCount()):
                protocol = self.stats_table.item(row, 0).text()
                count = self.stats_table.item(row, 1).text()
                pdf.drawString(50, y_position, protocol)
                pdf.drawString(200, y_position, count)
                y_position -= 20

                if y_position < 150:
                    pdf.showPage()
                    y_position = 750

            # Προσθήκη γραφημάτων στο PDF
            if os.path.exists(pie_chart_path):
                pdf.drawImage(pie_chart_path, 50, y_position - 300, width=500, height=300)

            if os.path.exists(bar_chart_path):
                pdf.showPage()
                pdf.drawImage(bar_chart_path, 50, 400, width=500, height=300)

            pdf.save()

            os.remove(pie_chart_path)
            os.remove(bar_chart_path)

            QMessageBox.information(self, "Success", "Statistics exported successfully to PDF!")

        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not export statistics: {e}")


# Στατιστικά για alerts
class AlertStatisticsDialog(QDialog):
    def __init__(self, parent, alert_data):
        super().__init__(parent)
        self.setWindowTitle("Alert Statistics")
        self.setGeometry(300, 300, 800, 600)

        self.alert_data = alert_data

        layout = QVBoxLayout()

        self.summary_label = QLabel("Alert Summary")
        layout.addWidget(self.summary_label)

        self.alert_table = QTableWidget(self)
        self.alert_table.setColumnCount(2)
        self.alert_table.setHorizontalHeaderLabels(["SID", "Count"])
        self.alert_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.alert_table)

        self.figure = Figure()
        self.canvas = FigureCanvas(self.figure)
        layout.addWidget(self.canvas)

        # Export Buttons
        button_layout = QHBoxLayout()
        export_csv_button = QPushButton("Export to CSV")
        export_csv_button.clicked.connect(self.export_to_csv)
        export_pdf_button = QPushButton("Export to PDF")
        export_pdf_button.clicked.connect(self.export_to_pdf)
        button_layout.addWidget(export_csv_button)
        button_layout.addWidget(export_pdf_button)
        layout.addLayout(button_layout)

        self.setLayout(layout)
        self.update_statistics(self.alert_data)

    def update_statistics(self, alert_data):
        self.alert_data = alert_data
        self.populate_statistics()
        self.plot_statistics()

    def populate_statistics(self):
        valid_alerts = [alert for alert in self.alert_data if alert and isinstance(alert, dict) and 'sid' in alert]
        sid_counts = Counter([str(alert['sid']) for alert in valid_alerts])
        total_alerts = len(valid_alerts)

        summary = f"Total Alerts: {total_alerts}"
        self.summary_label.setText(summary)

        self.alert_table.setRowCount(len(sid_counts))
        for row, (sid, count) in enumerate(sid_counts.items()):
            self.alert_table.setItem(row, 0, QTableWidgetItem(sid))
            self.alert_table.setItem(row, 1, QTableWidgetItem(str(count)))

    def plot_statistics(self):
        valid_alerts = [alert for alert in self.alert_data if alert and isinstance(alert, dict) and 'sid' in alert]
        sid_counts = Counter([str(alert['sid']) for alert in valid_alerts])

        self.figure.clear()
        ax = self.figure.add_subplot(111)
        ax.bar(sid_counts.keys(), sid_counts.values())
        ax.set_title("Alert Count per SID")
        ax.set_xlabel("SID")
        ax.set_ylabel("Count")
        self.canvas.draw()

    def export_to_csv(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Alert Stats", "", "CSV Files (*.csv)")
        if not path:
            return

        try:
            valid_alerts = [alert for alert in self.alert_data if alert and isinstance(alert, dict) and 'sid' in alert]
            sid_counts = Counter([str(alert['sid']) for alert in valid_alerts])

            with open(path, "w", newline="") as file:
                file.write("SID,Count\n")
                for sid, count in sid_counts.items():
                    file.write(f"{sid},{count}\n")

            QMessageBox.information(self, "Success", "Alert statistics exported to CSV!")
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Failed to export to CSV: {e}")

    def export_to_pdf(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Alert Stats PDF", "", "PDF Files (*.pdf)")
        if not path:
            return

        try:
            valid_alerts = [alert for alert in self.alert_data if alert and isinstance(alert, dict) and 'sid' in alert]
            sid_counts = Counter([str(alert['sid']) for alert in valid_alerts])

            chart_path = "alert_bar_chart.png"
            fig = Figure()
            ax = fig.add_subplot(111)
            ax.bar(sid_counts.keys(), sid_counts.values())
            ax.set_title("Alert Count per SID")
            fig.savefig(chart_path)

            pdf = canvas.Canvas(path, pagesize=letter)
            pdf.setFont("Helvetica-Bold", 16)
            pdf.drawString(50, 750, "Alert Statistics")
            pdf.setFont("Helvetica", 12)

            y = 700
            pdf.drawString(50, y, "SID")
            pdf.drawString(200, y, "Count")
            pdf.line(50, y - 5, 300, y - 5)
            y -= 20

            for sid, count in sid_counts.items():
                pdf.drawString(50, y, sid)
                pdf.drawString(200, y, str(count))
                y -= 20
                if y < 150:
                    pdf.showPage()
                    y = 750

            if os.path.exists(chart_path):
                pdf.showPage()
                pdf.drawImage(chart_path, 50, 400, width=500, height=300)

            pdf.save()
            os.remove(chart_path)

            QMessageBox.information(self, "Success", "Alert statistics exported to PDF!")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to export to PDF: {e}")

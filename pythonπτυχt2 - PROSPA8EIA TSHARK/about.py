from PyQt5.QtWidgets import QDialog, QVBoxLayout, QLabel, QPushButton


class About(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("About Packet Sniffer")
        self.setGeometry(100, 100, 400, 300)

        layout = QVBoxLayout()

        about_label = QLabel("""
        <h2>SNIFFX - Packet Sniffer</h2>
        <p><b>Version:</b> 1.0</p>
        <p>This program is a network packets sniffer.</p>
        <p><b>Features:</b></p>
        <ul>
            <li>Real-time packet sniffing</li>
            <li>Advanced filtering by protocol, length, source/destination IP</li>
            <li>Take statistics</li>
            <li>Save and load captured sessions</li>
        </ul>
        <p><b>Developer:</b> Despina Papadopoulou</p>
        <p>For more information, contact: <i>denapapadopoulou@gmail.com</i></p>
        """)
        about_label.setWordWrap(True)
        layout.addWidget(about_label)

        close_button = QPushButton("Close")
        close_button.clicked.connect(self.close)
        layout.addWidget(close_button)

        self.setLayout(layout)

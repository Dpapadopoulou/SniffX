import os
import webbrowser
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QPushButton, QGridLayout, QFrame, QMessageBox,
    QFileDialog, QHBoxLayout, QCheckBox, QDialog, QTableWidgetItem
)
from PyQt5.QtGui import QFont, QPixmap, QPalette, QBrush, QIcon
from PyQt5.QtCore import Qt
from scapy.layers.inet import IP, TCP, UDP
from about import About
from scapy.utils import wrpcap, rdpcap
from packet_sniffer import all_packets


class WelcomeScreen(QWidget):
    def __init__(self, main_app):
        super().__init__()
        self.setWindowTitle("SniffX")
        self.setWindowIcon(QIcon("icons/sniffx_logo.png"))
        self.setFixedSize(800, 650)  # Σταθερό μέγεθος

        self.main_app = main_app
        self.frames = []
        self.is_dark_mode = False
        self.init_ui()

    def init_ui(self):
        bg_image_path = "icons/back.jpg" # Background
        if os.path.exists(bg_image_path):
            palette = QPalette()
            pixmap = QPixmap(bg_image_path).scaled(self.size(), Qt.KeepAspectRatioByExpanding)
            brush = QBrush(pixmap)
            palette.setBrush(QPalette.Window, brush)
            self.setPalette(palette)
        else:
            print("Warning: Δεν βρέθηκε η εικόνα background.")

        layout = QVBoxLayout()
        layout.setSpacing(10)

        # Logo
        logo_label = QLabel(self)
        logo_pixmap = QPixmap("icons/sniffx_logo.png")
        if logo_pixmap.isNull():
            print("Warning: Δεν βρέθηκε το λογότυπο 'icons/sniffx_logo.png'")
        else:
            logo_pixmap = logo_pixmap.scaled(150, 150, Qt.KeepAspectRatio)
            logo_label.setPixmap(logo_pixmap)
            logo_label.setAlignment(Qt.AlignCenter)

        layout.addWidget(logo_label)

        # Όνομα Δημιουργού
        creator_label = QLabel("Developed by Δέσποινα Παπαδοπούλου")
        creator_label.setFont(QFont("Arial", 11))
        creator_label.setAlignment(Qt.AlignCenter)
        creator_label.setStyleSheet("color: #666; margin-bottom: 5px;")
        layout.addWidget(creator_label)

        # Τίτλος
        title = QLabel("Welcome to Packet Sniffer")
        title.setFont(QFont("Tahoma", 20, QFont.Bold))
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("color: white; background-color: #4390C4; padding: 10px; border-radius: 8px;")
        layout.addWidget(title)

        grid_layout = QGridLayout()
        grid_layout.setSpacing(15)

        options = [
            ("Create New Project", "icons/add-button.png"),
            ("Open Existing File", "icons/folder.png"),
            ("Tutorials", "icons/graduation-hat.png"),
            ("About", "icons/information.png"),
            ("Settings", "icons/settings.png"),
            ("Contact", "icons/email.png"),
        ]

        self.buttons = {}

        for i, (title, icon_path) in enumerate(options):
            btn = QPushButton(title)
            btn.setFont(QFont("Arial", 12, QFont.Bold))
            btn.setStyleSheet("""
                QPushButton {
                    padding: 12px;
                    text-align: left;
                    background-color: #E3F2FD;
                    border-radius: 8px;
                    border: 1px solid #B0BEC5;
                }
                QPushButton:hover {
                    background-color: #BBDEFB;
                }
                QPushButton:pressed {
                    background-color: #90CAF9;
                }
            """)

            button_layout = QHBoxLayout()

            icon_label = QLabel()
            pixmap = QPixmap(icon_path).scaled(28, 28, Qt.KeepAspectRatio)
            icon_label.setPixmap(pixmap)

            button_layout.addWidget(icon_label)
            button_layout.addWidget(btn)
            button_layout.addStretch()



            frame = QFrame()
            frame_layout = QVBoxLayout()
            frame_layout.addLayout(button_layout)
            frame.setLayout(frame_layout)

            frame.setStyleSheet("""
                QFrame {
                    background-color: white;
                    border-radius: 8px;
                    padding: 8px;
                    border: 1px solid #ccc;
                    box-shadow: 2px 2px 10px rgba(0, 0, 0, 0.1);
                }
            """)

            grid_layout.addWidget(frame, i // 2, i % 2)
            self.frames.append(frame)
            self.buttons[title] = btn

        layout.addLayout(grid_layout)

        # Kουμπιά και λειτουργίες
        self.buttons["Create New Project"].clicked.connect(self.create_new_project)
        self.buttons["Open Existing File"].clicked.connect(self.open_pcap_file)
        self.buttons["Tutorials"].clicked.connect(self.show_tutorials)
        self.buttons["About"].clicked.connect(self.show_about)
        self.buttons["Settings"].clicked.connect(self.show_settings)
        self.buttons["Contact"].clicked.connect(self.open_contact)

        self.setLayout(layout)

    # Δημιουργία Project
    def create_new_project(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "Create New PCAP File", "", "PCAP Files (*.pcap)")

        if file_path:
            try:
                wrpcap(file_path, [])
                QMessageBox.information(self, "Success", f"New file created: {file_path}")

                self.main_app.set_active_project("New Project", file_path)
                self.main_app.start_main_window()
                self.close()

            except Exception as e:
                QMessageBox.critical(self, "Error", f"Could not create file: {e}")

    # Άνοιγμα υπάρχοντος αρχείου
    def open_pcap_file(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Open Project", "", "PCAP Files (*.pcap)")

        if not file_path:
            return

        QMessageBox.information(self, "Project Opened", f"Opened project: {file_path}")

        self.main_app.set_active_project("Opened Project", file_path)

        self.main_app.start_main_window()

        self.main_app.main_window.load_pcap_file(file_path)

        self.close()

    # Tutorials
    def show_tutorials(self):
        webbrowser.open("https://www.youtube.com/results?search_query=how+to+make+a+packet+sniffer+in+python")

    # Άνοιγμα παραθύρου about
    def show_about(self):
        about_dialog = About(self)
        about_dialog.exec_()

    # Ρυθμίσεις
    def show_settings(self):
        print("Opening settings")
        settings_dialog = SettingsDialog(self)
        settings_dialog.exec_()

    # Παράθυρο με στοιχεία επικοινωνίας
    def open_contact(self):
        QMessageBox.information(self, "Contact Information",
                                "👩‍🎓 Student: Δέσποινα Παπαδοπούλου\n"
                                "🏫 University: Διεθνές Πανεπιστήμιο Ελλάδος\n"
                                "🎓 AEM: 19067\n"
                                "📧 Email: denapapadopoulou@gmail.com\n"
                                "🌐 Project Repository: github.com/despoina/packetsniffer")

    # dark mode
    def enable_dark_mode(self):
        self.is_dark_mode = True
        self.setStyleSheet("""
               QWidget {
                   background-color: black;
                   color: white;
               }
               QLabel {
                   color: white;
               }
               QPushButton {
                   background-color: #1E1E1E;
                   color: white;
                   border: 1px solid #555;
                   border-radius: 5px;
                   padding: 10px;
               }
               QPushButton:hover {
                   background-color: #333;
               }
               QPushButton:disabled {
                   background-color: #252525;
                   color: #666;
                   border: 1px solid #444;
               }
           """)

        for frame in self.frames:
            frame.setStyleSheet("""
                   QFrame {
                       background-color: #121212;
                       border-radius: 8px;
                       padding: 10px;
                       border: 1px solid #333;
                   }
               """)
        for btn in self.buttons.values():
            btn.setStyleSheet("""
                QPushButton {
                    background-color: #1E1E1E;  /* Μαύρο φόντο */
                    color: white;
                    border-radius: 8px;
                    border: 1px solid #555;
                    padding: 12px;
                }
                QPushButton:hover {
                    background-color: #333;  /* Ελαφρώς πιο φωτεινό γκρι */
                }
                QPushButton:pressed {
                    background-color: #444;  /* Ακόμα πιο φωτεινό γκρι */
                }
            """)

        self.update()

    # Απενεργοποίηση dark mode
    def disable_dark_mode(self):
        self.is_dark_mode = False

        bg_image_path = "icons/back.jpg"
        if os.path.exists(bg_image_path):
            palette = QPalette()
            pixmap = QPixmap(bg_image_path).scaled(self.size(), Qt.KeepAspectRatioByExpanding)
            brush = QBrush(pixmap)
            palette.setBrush(QPalette.Window, brush)
            self.setPalette(palette)
        else:
            print("Warning: Δεν βρέθηκε η εικόνα background.")

        for frame in self.frames:
            frame.setStyleSheet("""
                QFrame {
                    background-color: transparent;
                    border-radius: 8px;
                    padding: 10px;
                    border: none;
                }
            """)

        for btn in self.buttons.values():
            btn.setStyleSheet("""
                QPushButton {
                    background-color: #E3F2FD;
                    color: black;
                    border-radius: 8px;
                    border: 1px solid #B0BEC5;
                    padding: 12px;
                }
                QPushButton:hover {
                    background-color: #BBDEFB;
                }
                QPushButton:pressed {
                    background-color: #90CAF9;
                }
            """)

        for label in self.findChildren(QLabel):
            label.setStyleSheet("color: black; background-color: transparent;")

        self.update()


# dark mode
class SettingsDialog(QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setGeometry(200, 200, 350, 200)
        self.parent_window = parent

        layout = QVBoxLayout()
        layout.setSpacing(15)

        # Τίτλος
        title_label = QLabel("Settings")
        title_label.setFont(QFont("Arial", 14, QFont.Bold))
        layout.addWidget(title_label)

        # Dark Mode
        self.dark_mode_checkbox = QCheckBox("Enable Dark Mode")
        self.dark_mode_checkbox.setChecked(self.parent_window.is_dark_mode)
        self.dark_mode_checkbox.setFont(QFont("Arial", 12))
        self.dark_mode_checkbox.stateChanged.connect(self.toggle_dark_mode)
        layout.addWidget(self.dark_mode_checkbox)

        # Update Button
        check_updates_button = QPushButton("Check for Updates")
        check_updates_button.setFont(QFont("Arial", 12))
        check_updates_button.setStyleSheet("""
            QPushButton {
                background-color: #007acc;
                color: white;
                border: none;
                border-radius: 5px;
                padding: 8px;
            }
            QPushButton:hover {
                background-color: #005f99;
            }
        """)
        check_updates_button.clicked.connect(self.check_for_updates)
        layout.addWidget(check_updates_button)

        # Close Button
        close_button = QPushButton("Close")
        close_button.setFont(QFont("Arial", 12))
        close_button.setStyleSheet("""
            QPushButton {
                background-color: #888;
                color: white;
                border: none;
                border-radius: 5px;
                padding: 8px;
            }
            QPushButton:hover {
                background-color: #666;
            }
        """)
        close_button.clicked.connect(self.close)
        layout.addWidget(close_button)

        self.setLayout(layout)

    # Ενεργοποίηση και απενεργοποίηση dark mode
    def toggle_dark_mode(self):
        print(f"Dark Mode checkbox state: {self.dark_mode_checkbox.isChecked()}")
        if self.dark_mode_checkbox.isChecked():
            self.parent_window.enable_dark_mode()
        else:
            self.parent_window.disable_dark_mode()

    def check_for_updates(self):
        QMessageBox.information(self, "Check for Updates", "You are using the latest version of Packet Sniffer!")


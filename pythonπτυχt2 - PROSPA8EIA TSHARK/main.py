import os
import sys
from PyQt5.QtWidgets import QApplication, QMainWindow, QMessageBox
from welcome import WelcomeScreen
from interface import MainWindow


class MainApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.project_name = None
        self.project_path = None
        self.main_window = None

        self.setWindowTitle("SniffX - [No File]")

        # Welcome Screen
        self.welcome_screen = WelcomeScreen(self)
        self.welcome_screen.show()

    #ενεργό project με τίτλο και διαδρομή
    def set_active_project(self, name, path):

        self.project_name = name
        self.project_path = path

        print(f"DEBUG: Active project set -> Name: {self.project_name}, Path: {self.project_path}")

        self.update_window_title()

    # PATH ανανεώνει το όνομα
    def update_window_title(self):

        file_name = os.path.basename(self.project_path) if self.project_path else "No File"
        print(f"DEBUG: Updating window title to: SniffX - {file_name}")
        self.setWindowTitle(f"SniffX - {file_name}")

    # Εκκίνηση κύριου παραθύρου
    def start_main_window(self):

        if not self.project_name or not self.project_path:
            QMessageBox.warning(self, "No Project", "You must create or open a project first!")
            return

        print(f"DEBUG: Starting Main Window with project -> Name: {self.project_name}, Path: {self.project_path}") 

        if not self.main_window:  #MainWindow αν δεν υπάρχει
            self.main_window = MainWindow(self.project_name, self.project_path)

        self.main_window.setWindowTitle(f"SniffX - {os.path.basename(self.project_path)}")
        self.main_window.show()

        self.main_window.load_pcap_file(self.project_path)  # Φορτώνει PCAP αρχείο

        if self.welcome_screen:
            self.welcome_screen.close()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    main_app = MainApp()
    sys.exit(app.exec_())

from PyQt5.QtWidgets import QMenuBar, QAction

from Suricata_alters import AlertLogDialog
from about import About
from packet_sniffer import gui_alert_log
from stats import AlertStatisticsDialog

def create_menu(parent):
    menubar = QMenuBar(parent)

    # File Menu
    file_menu = menubar.addMenu("File")
    new_action = QAction("New File", parent)
    open_action = QAction("Open File", parent)
    save_action = QAction("Save", parent)
    exit_action = QAction("Exit", parent)


    file_menu.addAction(new_action)
    file_menu.addAction(save_action)
    file_menu.addAction(open_action)
    file_menu.addSeparator()
    file_menu.addAction(exit_action)

    # Edit Menu
    edit_menu = menubar.addMenu("Edit")
    start_action = QAction("Start", parent)
    stop_action = QAction("Stop", parent)
    clear_action=QAction("Clear", parent)

    edit_menu.addAction(start_action)
    edit_menu.addAction(stop_action)
    edit_menu.addAction(clear_action)

    # View Menu
    view_menu = menubar.addMenu("View")
    stats_action = QAction("View Packet Statistics", parent)
    stats_action.triggered.connect(lambda: getattr(parent, "show_packet_statistics", lambda: None)())

    # View Alert Stats
    alerts_action = QAction("View Alert Statistics", parent)
    alerts_action.triggered.connect(lambda: AlertStatisticsDialog(parent, gui_alert_log).exec_())
    view_menu.addAction(alerts_action)

    view_menu.addAction(stats_action)

    # Suricata Menu
    suricata_menu = menubar.addMenu("Suricata")
    start_suricata_action = QAction("Start Suricata", parent)
    stop_suricata_action = QAction("Stop Suricata", parent)
    view_alerts_action = QAction("View Alert Log", parent)

    start_suricata_action.triggered.connect(parent.start_suricata)
    stop_suricata_action.triggered.connect(parent.stop_suricata)

    suricata_menu.addAction(start_suricata_action)
    suricata_menu.addAction(stop_suricata_action)

    view_alerts_action.triggered.connect(lambda: AlertLogDialog(gui_alert_log, parent).exec_())

    suricata_menu.addAction(view_alerts_action)

    # Help Menu
    help_menu = menubar.addMenu("Help")
    about_action = QAction("About", parent)
    help_menu.addAction(about_action)

    about_action.triggered.connect(lambda: About(parent).exec_())
    help_menu.addAction(about_action)

    # Σύνδεση ενεργειών με μεθόδους
    new_action.triggered.connect(parent.new_file)
    open_action.triggered.connect(parent.open_pcap_file)
    save_action.triggered.connect(parent.save_session)
    exit_action.triggered.connect(parent.close)
    stats_action.triggered.connect(lambda: print("Viewing statistics"))
    about_action.triggered.connect(lambda: print("About this application"))

    start_action.triggered.connect(parent.start_sniffing)
    stop_action.triggered.connect(parent.stop_sniffing)
    clear_action.triggered.connect(parent.clear_sniffed_packets)

    return menubar

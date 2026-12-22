Device Network Scanner

A Python-Based Windows Network Monitoring and Investigation Tool

Developed by Sohail Khan | Cybersecurity | Blue Team | SOC


📌 Overview

SOC Device Network Scanner is a Windows-based network monitoring application developed in Python. It helps users monitor active network connections, inspect network activity, and identify the processes associated with network communication.

The tool provides a graphical interface where users can examine local and remote IP addresses, connection states, listening ports, process IDs (PIDs), and associated process information.

The project is designed around practical endpoint network visibility and basic investigation workflows commonly relevant to Security Operations Center (SOC) analysts.

Instead of relying entirely on command-line utilities, the application presents network connection information through an accessible graphical dashboard.

 Project Objectives

The main objectives of this project are:

- Provide visibility into active network connections on a Windows device.
- Help identify processes responsible for network communication.
- Make local and remote connection information easier to investigate.
- Provide visibility into listening ports and connection states.
- Maintain historical scan information locally.
- Demonstrate practical Python development for defensive cybersecurity operations.

 Key Features

1. Active Network Connection Monitoring

Monitor network connections currently visible on the local Windows system.

The application helps examine:

- Local IP addresses
- Local ports
- Remote IP addresses
- Remote ports
- Connection states
- Associated processes

2. Process Identification

Identify the processes associated with network connections.

Available process information includes:

- Process name
- Process ID (PID)
- Executable path, where accessible

This information helps investigate which applications are communicating over the network.

3. Listening Port Visibility

Inspect listening network ports on the local device.

Listening ports can help identify applications and services waiting for incoming connections.

4. Connection Investigation

Examine individual network connections to understand their associated process and connection details.

This can support initial investigation of unfamiliar or unexpected network activity.

5. Local Scan History

The application uses SQLite to maintain scan history locally.

Database file:

"network_scanner_history.db"

This allows scan information to be retained between application sessions.

6. Graphical User Interface

Built with CustomTkinter to provide a graphical interface for monitoring and inspecting network activity.

The interface aims to make network information easier to understand without requiring users to execute multiple terminal commands.



 Technology Stack

Technology| Purpose
Python| Core application development
CustomTkinter| Graphical user interface
Psutil| System and network connection monitoring
Socket| Network-related operations
SQLite| Local scan-history storage
Threading| Background operations, where implemented

 Cybersecurity Use Cases

The application demonstrates several concepts relevant to endpoint monitoring and SOC investigations.

Suspicious Network Connections

An analyst can inspect unfamiliar remote IP addresses and investigate the processes associated with those connections.

Unexpected Listening Ports

An analyst can examine listening ports and identify the applications or services associated with them.

Process-Based Investigation

When an unfamiliar process appears in connection information, its process ID, name, and executable path can help guide further investigation.

Initial Endpoint Investigation

The application can provide useful endpoint network information during an initial investigation of suspicious activity.

«Important: The tool provides network visibility. It does not independently establish that a connection, process, or IP address is malicious.»

 Installation

Requirements

- Windows 10 or Windows 11
- Python 3.x
- pip package manager

1. Clone the Repository

git clone https://github.com/Sohail-defends/SOC-Device-Network-Scanner.git

2. Navigate to the Project Directory

cd SOC-Device-Network-Scanner

3. Install Dependencies

pip install customtkinter psutil

4. Run the Application

python "Network Scanner.py"

---

📁 Project Structure

SOC-Device-Network-Scanner/
│
├── Network Scanner.py
│
├── README.md
│
├── .gitignore
│
└── network_scanner_history.db

The SQLite database is generated and maintained locally. Personal scan history is excluded from the public GitHub repository.

⚠️ Technical Limitations

This project focuses on endpoint network connection visibility.

Some important limitations:

- It monitors operating-system network connection information rather than capturing every network packet.
- It does not provide full packet inspection.
- It does not independently identify malware.
- It does not guarantee that every network connection can be attributed to a process.
- Process information may be unavailable because of Windows permissions.
- IP addresses alone cannot establish whether network activity is malicious.
- It is not a replacement for an EDR, NDR, firewall, or SIEM platform.

These limitations are important when interpreting investigation results.

 Security and Privacy

- Designed for authorized monitoring of systems.
- Scan history is stored locally using SQLite.
- Personal scan-history databases should not be published.
- Network information should be handled responsibly.
- Use the application only on devices and networks you are authorized to monitor.

 Future Development

Potential improvements include:

- Improved connection investigation.
- Better suspicious connection identification.
- Enhanced process information.
- More detailed scan-history management.
- Additional investigation and reporting capabilities.
- Improved monitoring and filtering options.

ENGINEERED BY

Sohail Khan

Cybersecurity | Blue Team | SOC Operations

GitHub: "Sohail-defends" (https://github.com/Sohail-defends)



📄 License

This project is published for educational and cybersecurity development purposes. A formal open-source license should be added separately if reuse and redistribution permissions are intended.



Built to improve endpoint network visibility and support defensive cybersecurity investigations.

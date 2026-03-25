"""
Author: Hamida Fathi
Assignment: #2
Description: Port Scanner — A tool that scans a target machine for open network ports
"""

import socket
import threading
import sqlite3
import os
import platform
import datetime

print("Python Version:", platform.python_version())
print("Operating System:", os.name)

# This dictionary stores common port numbers and their service names.
common_ports = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt"
}


class NetworkTool:
    def __init__(self, target):
        self.__target = target

    # Q3: What is the benefit of using @property and @target.setter?
    # Using @property and a setter lets us control how the private target value is accessed and changed.
    # This is better than changing self.__target directly because we can validate the value before saving it.
    # In this program, the setter prevents the target from being changed to an empty string.
    @property
    def target(self):
        return self.__target

    @target.setter
    def target(self, value):
        if value != "":
            self.__target = value
        else:
            print("Error: Target cannot be empty")

    def __del__(self):
        print("NetworkTool instance destroyed")


# Q1: How does PortScanner reuse code from NetworkTool?
# PortScanner reuses the target field and the property methods by inheriting from NetworkTool.
# Instead of writing the same target setup code again, it calls super().__init__(target) to use the parent constructor.
# A specific example is that PortScanner can access self.target in scan_port() even though target is defined in NetworkTool.
class PortScanner(NetworkTool):
    def __init__(self, target):
        super().__init__(target)
        self.scan_results = []
        self.lock = threading.Lock()

    def __del__(self):
        print("PortScanner instance destroyed")
        super().__del__()

    def scan_port(self, port):
        sock = None
        # Q4: What would happen without try-except here?
        # Without try-except, a socket error could stop the whole program when a machine is unreachable or a network problem happens.
        # That means one failed connection could crash the scanner before the remaining ports are checked.
        # Exception handling allows the program to continue scanning and print a clear error message instead.
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port))

            if result == 0:
                status = "Open"
            else:
                status = "Closed"

            service_name = common_ports.get(port, "Unknown")

            with self.lock:
                self.scan_results.append((port, status, service_name))

        except socket.error as e:
            print(f"Error scanning port {port}: {e}")

        finally:
            if sock:
                sock.close()

    def get_open_ports(self):
        return [result for result in self.scan_results if result[1] == "Open"]

    # Q2: Why do we use threading instead of scanning one port at a time?
    # Threading makes the scan faster because multiple ports can be checked at the same time instead of waiting for each one to finish.
    # If we scanned 1024 ports one by one, the program could take a long time, especially because each closed port may wait for a timeout.
    # By using threads, the total scan time is reduced and the scanner becomes more efficient.
    def scan_range(self, start_port, end_port):
        threads = []

        for port in range(start_port, end_port + 1):
            thread = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(thread)

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()


def save_results(target, results):
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT,
                port INTEGER,
                status TEXT,
                service TEXT,
                scan_date TEXT
            )
        """)

        for port, status, service in results:
            cursor.execute("""
                INSERT INTO scans (target, port, status, service, scan_date)
                VALUES (?, ?, ?, ?, ?)
            """, (target, port, status, service, str(datetime.datetime.now())))

        conn.commit()
        conn.close()

    except sqlite3.Error as e:
        print(f"Database error: {e}")


def load_past_scans():
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()

        cursor.execute("SELECT target, port, status, service, scan_date FROM scans")
        rows = cursor.fetchall()

        if rows:
            for row in rows:
                target, port, status, service, scan_date = row
                print(f"[{scan_date}] {target} : Port {port} ({service}) - {status}")
        else:
            print("No past scans found.")

        conn.close()

    except sqlite3.Error:
        print("No past scans found.")


def get_valid_port(prompt, start_limit=1, end_limit=1024, min_value=None):
    while True:
        try:
            value = int(input(prompt))
            if value < start_limit or value > end_limit:
                print("Port must be between 1 and 1024.")
            elif min_value is not None and value < min_value:
                print("End port must be greater than or equal to start port.")
            else:
                return value
        except ValueError:
            print("Invalid input. Please enter a valid integer.")


if __name__ == "__main__":
    target = input("Enter target IP (press Enter for 127.0.0.1): ").strip()
    if target == "":
        target = "127.0.0.1"

    start_port = get_valid_port("Enter starting port (1-1024): ")
    end_port = get_valid_port(
        "Enter ending port (1-1024): ",
        min_value=start_port
    )

    scanner = PortScanner(target)

    print(f"Scanning {target} from port {start_port} to {end_port}...")
    scanner.scan_range(start_port, end_port)

    open_ports = scanner.get_open_ports()

    print(f"--- Scan Results for {target} ---")
    for port, status, service in open_ports:
        print(f"Port {port}: {status} ({service})")
    print("------")
    print(f"Total open ports found: {len(open_ports)}")

    save_results(target, scanner.scan_results)

    show_history = input("Would you like to see past scan history? (yes/no): ").strip().lower()
    if show_history == "yes":
        load_past_scans()

# Q5: New Feature Proposal
# One additional feature I would add is filtering scan results by status or service name before displaying them to the user.
# I would use a list comprehension to create a new list containing only open ports or only ports that match a selected service, such as HTTP or SSH.
# Diagram: See diagram_studentID.png in the repository root
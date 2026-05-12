#!/usr/bin/env python3
"""
Projet 10: Analyseur de sécurité réseau (NIDS/HIDS) avec détection d'intrusions
"""

from collections import defaultdict, Counter
from datetime import datetime, timedelta
from typing import Dict, List, Set, Tuple, Optional
import statistics
import re

class Alert:
    def __init__(self, timestamp: datetime, source: str, severity: str, message: str):
        self.timestamp = timestamp
        self.source = source
        self.severity = severity
        self.message = message
    
    def __str__(self):
        return f"[{self.timestamp}] {self.severity} [{self.source}] {self.message}"

class NetworkLogEntry:
    def __init__(self, line: str):
        parts = line.strip().split(',')
        if len(parts) >= 5:
            self.timestamp = datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S")
            self.src_ip = parts[1]
            self.dst_ip = parts[2]
            self.port = int(parts[3])
            self.protocol = parts[4]
        else:
            self.timestamp = datetime.now()
            self.src_ip = parts[0] if len(parts) > 0 else ""
            self.dst_ip = parts[1] if len(parts) > 1 else ""
            self.port = int(parts[2]) if len(parts) > 2 else 0
            self.protocol = parts[3] if len(parts) > 3 else ""

class SystemLogEntry:
    def __init__(self, line: str):
        parts = line.strip().split('|')
        if len(parts) >= 4:
            self.timestamp = datetime.strptime(parts[0], "%Y-%m-%d %H:%M:%S")
            self.user = parts[1]
            self.action = parts[2]
            self.target = parts[3]
        else:
            self.timestamp = datetime.now()
            self.user = parts[0] if len(parts) > 0 else ""
            self.action = parts[1] if len(parts) > 1 else ""
            self.target = parts[2] if len(parts) > 2 else ""

class SecurityAnalyzer:
    def __init__(self):
        self.alert_history: List[Alert] = []
        
        # Seuils configurables
        self.port_scan_threshold = 10
        self.ssh_bruteforce_threshold = 5
        self.time_window = 60  # secondes
        
        # Fichiers sensibles
        self.sensitive_files = {
            "/etc/passwd", "/etc/shadow", "/etc/sudoers",
            "/etc/ssh/sshd_config", "/var/log/auth.log"
        }
    
    def calculate_thresholds(self, data: List[float]) -> Tuple[float, float]:
        """Calcule la moyenne et l'écart-type pour des seuils statistiques"""
        if len(data) < 2:
            return 0, 0
        mean = statistics.mean(data)
        stdev = statistics.stdev(data)
        return mean, stdev
    
    # ============ MODE NIDS ============
    
    def analyze_network_logs(self, log_file_content: str) -> List[Alert]:
        """Analyse un fichier de logs réseau"""
        alerts = []
        entries = []
        
        for line in log_file_content.strip().split('\n'):
            if line and not line.startswith('#'):
                try:
                    entries.append(NetworkLogEntry(line))
                except:
                    continue
        
        # 1. Détection de scan de ports
        port_scans = self._detect_port_scan(entries)
        alerts.extend(port_scans)
        
        # 2. Détection force brute SSH
        ssh_bruteforce = self._detect_ssh_bruteforce(entries)
        alerts.extend(ssh_bruteforce)
        
        # 3. Détection pics de trafic anormaux (DDoS simulé)
        ddos = self._detect_ddos(entries)
        alerts.extend(ddos)
        
        return alerts
    
    def _detect_port_scan(self, entries: List[NetworkLogEntry]) -> List[Alert]:
        """Détecte les scans de ports"""
        alerts = []
        
        # Grouper par source IP
        src_connections = defaultdict(set)
        for entry in entries:
            src_connections[entry.src_ip].add(entry.port)
        
        for src_ip, ports in src_connections.items():
            if len(ports) >= self.port_scan_threshold:
                alert = Alert(
                    timestamp=datetime.now(),
                    source="NIDS",
                    severity="HIGH" if len(ports) > 20 else "MEDIUM",
                    message=f"Port scan détecté depuis {src_ip}: {len(ports)} ports distincts"
                )
                alerts.append(alert)
        
        return alerts
    
    def _detect_ssh_bruteforce(self, entries: List[NetworkLogEntry]) -> List[Alert]:
        """Détecte les attaques par force brute SSH"""
        alerts = []
        
        # Filtrer les tentatives SSH
        ssh_attempts = [e for e in entries if e.port == 22]
        
        # Grouper par source IP
        attempts_count = defaultdict(int)
        for entry in ssh_attempts:
            attempts_count[entry.src_ip] += 1
        
        for src_ip, count in attempts_count.items():
            if count >= self.ssh_bruteforce_threshold:
                alert = Alert(
                    timestamp=datetime.now(),
                    source="NIDS",
                    severity="HIGH",
                    message=f"Force brute SSH depuis {src_ip}: {count} tentatives"
                )
                alerts.append(alert)
        
        return alerts
    
    def _detect_ddos(self, entries: List[NetworkLogEntry]) -> List[Alert]:
        """Détecte les pics de trafic anormaux (simulation DDoS)"""
        alerts = []
        
        if len(entries) < 10:
            return alerts
        
        # Calculer paquets par seconde
        if len(entries) > 1:
            time_span = (entries[-1].timestamp - entries[0].timestamp).total_seconds()
            if time_span > 0:
                rate = len(entries) / time_span
                
                mean, stdev = self.calculate_thresholds([rate])
                
                if len(entries) > 100 and rate > mean + 3 * stdev:
                    alert = Alert(
                        timestamp=datetime.now(),
                        source="NIDS",
                        severity="CRITICAL",
                        message=f"Trafic anormal détecté: {rate:.1f} paquets/s (moyenne: {mean:.1f})"
                    )
                    alerts.append(alert)
        
        return alerts
    
    # ============ MODE HIDS ============
    
    def analyze_system_logs(self, log_file_content: str) -> List[Alert]:
        """Analyse un fichier de logs système"""
        alerts = []
        entries = []
        
        for line in log_file_content.strip().split('\n'):
            if line and not line.startswith('#'):
                try:
                    entries.append(SystemLogEntry(line))
                except:
                    continue
        
        # 1. Modifications suspectes de fichiers sensibles
        mod_alerts = self._detect_sensitive_file_modifications(entries)
        alerts.extend(mod_alerts)
        
        # 2. Élévation de privilèges inattendue
        priv_alerts = self._detect_privilege_escalation(entries)
        alerts.extend(priv_alerts)
        
        # 3. Connexions hors horaires
        access_alerts = self._detect_out_of_hours_access(entries)
        alerts.extend(access_alerts)
        
        return alerts
    
    def _detect_sensitive_file_modifications(self, entries: List[SystemLogEntry]) -> List[Alert]:
        """Détecte les modifications de fichiers sensibles"""
        alerts = []
        
        for entry in entries:
            if entry.target in self.sensitive_files and entry.action in ['modify', 'write', 'delete']:
                alert = Alert(
                    timestamp=entry.timestamp,
                    source="HIDS",
                    severity="CRITICAL",
                    message=f"Modification suspecte de fichier sensible: {entry.target} par {entry.user}"
                )
                alerts.append(alert)
        
        return alerts
    
    def _detect_privilege_escalation(self, entries: List[SystemLogEntry]) -> List[Alert]:
        """Détecte les élévations de privilèges inattendues"""
        alerts = []
        
        for entry in entries:
            # Simulation: un utilisateur normal qui utilise sudo
            if entry.user != 'root' and entry.action == 'sudo':
                alert = Alert(
                    timestamp=entry.timestamp,
                    source="HIDS",
                    severity="MEDIUM",
                    message=f"Élévation de privilèges: {entry.user} a utilisé sudo sur {entry.target}"
                )
                alerts.append(alert)
        
        return alerts
    
    def _detect_out_of_hours_access(self, entries: List[SystemLogEntry]) -> List[Alert]:
        """Détecte les connexions hors horaires de travail"""
        alerts = []
        
        for entry in entries:
            hour = entry.timestamp.hour
            
            # Hors horaires: avant 6h ou après 22h
            if hour < 6 or hour > 22:
                alert = Alert(
                    timestamp=entry.timestamp,
                    source="HIDS",
                    severity="LOW" if entry.user == 'root' else "MEDIUM",
                    message=f"Activité hors horaires: {entry.user} - {entry.action} à {entry.timestamp}"
                )
                alerts.append(alert)
        
        return alerts
    
    def generate_report(self, alerts: List[Alert]) -> str:
        """Génère un rapport récapitulatif des alertes"""
        if not alerts:
            return "✅ Aucune alerte détectée."
        
        report_lines = []
        report_lines.append("=" * 70)
        report_lines.append("RAPPORT DE SÉCURITÉ - DÉTECTION D'INTRUSIONS")
        report_lines.append("=" * 70)
        
        # Trier par sévérité
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        alerts.sort(key=lambda a: severity_order.get(a.severity, 4))
        
        # Compter par sévérité
        counts = Counter(alert.severity for alert in alerts)
        report_lines.append("\n📊 RÉSUMÉ DES ALERTES:")
        for severity, count in counts.items():
            report_lines.append(f"   {severity}: {count}")
        
        report_lines.append("\n📋 DÉTAIL DES ALERTES:")
        for alert in alerts:
            report_lines.append(f"\n[{alert.severity}] {alert.message}")
            report_lines.append(f"   Source: {alert.source} | {alert.timestamp}")
        
        report_lines.append(f"\n📅 Total alertes: {len(alerts)}")
        
        return '\n'.join(report_lines)


# Exemple d'utilisation
if __name__ == "__main__":
    analyzer = SecurityAnalyzer()
    
    # Logs réseau simulés
    network_logs = """
# timestamp,src_ip,dst_ip,port,protocol
2024-01-15 08:00:00,192.168.1.100,10.0.0.1,80,tcp
2024-01-15 08:00:01,192.168.1.100,10.0.0.1,443,tcp
2024-01-15 08:00:02,192.168.1.100,10.0.0.1,22,tcp
2024-01-15 08:00:03,192.168.1.100,10.0.0.1,8080,tcp
2024-01-15 08:00:04,192.168.1.100,10.0.0.1,3306,tcp
2024-01-15 08:00:05,192.168.1.100,10.0.0.1,21,tcp
2024-01-15 08:00:06,192.168.1.100,10.0.0.1,25,tcp
2024-01-15 08:00:07,192.168.1.100,10.0.0.1,110,tcp
2024-01-15 08:00:08,192.168.1.100,10.0.0.1,143,tcp
2024-01-15 08:00:09,192.168.1.100,10.0.0.1,993,tcp
2024-01-15 08:00:10,192.168.1.100,10.0.0.1,995,tcp
    """
    
    # Logs système simulés
    system_logs = """
# timestamp|user|action|target
2024-01-15 23:30:00|alice|login|console
2024-01-15 23:31:00|alice|sudo|/etc/sudoers
2024-01-15 23:32:00|alice|modify|/etc/passwd
2024-01-15 03:00:00|bob|login|ssh
2024-01-15 03:01:00|bob|read|/etc/shadow
    """
    
    print("🔍 Analyse NIDS (Réseau)...")
    nids_alerts = analyzer.analyze_network_logs(network_logs)
    
    print("🔍 Analyse HIDS (Système)...")
    hids_alerts = analyzer.analyze_system_logs(system_logs)
    
    all_alerts = nids_alerts + hids_alerts
    
    print(analyzer.generate_report(all_alerts))
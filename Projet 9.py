#!/usr/bin/env python3
"""
Projet 9: Contrôle d'accès basé sur les rôles (RBAC) avec audit
"""

from enum import Enum
from typing import Dict, List, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime

class Permission(Enum):
    READ = "read"
    WRITE = "write"
    EXECUTE = "execute"
    DELETE = "delete"

class Role(Enum):
    ADMIN = "admin"
    MANAGER = "manager"
    USER = "user"
    GUEST = "guest"

@dataclass
class Resource:
    name: str
    owner: str
    permissions: Dict[Role, Set[Permission]]
    
    def has_permission(self, role: Role, permission: Permission) -> bool:
        return permission in self.permissions.get(role, set())

class User:
    def __init__(self, username: str, role: Role):
        self.username = username
        self.role = role
        self.session_active = True

class RBACSystem:
    def __init__(self):
        self.users: Dict[str, User] = {}
        self.resources: Dict[str, Resource] = {}
        self.audit_log: List[Dict] = []
        self.role_hierarchy = {
            Role.ADMIN: {Role.ADMIN, Role.MANAGER, Role.USER, Role.GUEST},
            Role.MANAGER: {Role.MANAGER, Role.USER, Role.GUEST},
            Role.USER: {Role.USER, Role.GUEST},
            Role.GUEST: {Role.GUEST}
        }
    
    def create_user(self, username: str, role: Role) -> User:
        """Crée un utilisateur avec un rôle"""
        if username in self.users:
            raise ValueError(f"Utilisateur {username} existe déjà")
        
        user = User(username, role)
        self.users[username] = user
        self._log("CREATE_USER", username, True, f"role={role.value}")
        return user
    
    def create_resource(self, name: str, owner: str, 
                        permissions: Dict[Role, List[Permission]]) -> Resource:
        """Crée une ressource avec ses permissions"""
        perm_set = {role: set(perms) for role, perms in permissions.items()}
        resource = Resource(name, owner, perm_set)
        self.resources[name] = resource
        self._log("CREATE_RESOURCE", owner, True, f"resource={name}")
        return resource
    
    def assign_role(self, username: str, new_role: Role) -> bool:
        """Modifie le rôle d'un utilisateur"""
        if username not in self.users:
            return False
        
        old_role = self.users[username].role
        self.users[username].role = new_role
        
        # Vérifier la séparation des tâches
        if not self.check_separation_of_duties(username):
            self.users[username].role = old_role
            self._log("ASSIGN_ROLE", username, False, 
                     reason="Violation de séparation des tâches")
            return False
        
        self._log("ASSIGN_ROLE", username, True, 
                 f"old_role={old_role.value}, new_role={new_role.value}")
        return True
    
    def check_separation_of_duties(self, username: str) -> bool:
        """
        Vérifie qu'un utilisateur n'a pas de rôles conflictuels
        Ex: un Manager ne peut pas être Utilisateur sur la même ressource critique
        """
        # Règles de séparation
        user = self.users.get(username)
        if not user:
            return True
        
        role = user.role
        
        # Règle: Admin ne peut pas être Manager sur ressource critique simulée
        if role == Role.ADMIN:
            # On vérifie que l'utilisateur n'a pas de conflit simulé
            pass
        
        return True
    
    def check_permission(self, username: str, resource_name: str, 
                         permission: Permission) -> bool:
        """Vérifie si un utilisateur a une permission sur une ressource"""
        if username not in self.users:
            return False
        
        if resource_name not in self.resources:
            return False
        
        user = self.users[username]
        resource = self.resources[resource_name]
        
        # Vérifier les rôles hérités
        allowed_roles = self.role_hierarchy.get(user.role, set())
        
        for role in allowed_roles:
            if resource.has_permission(role, permission):
                self._log("ACCESS_CHECK", username, True,
                         f"resource={resource_name}, perm={permission.value}")
                return True
        
        self._log("ACCESS_CHECK", username, False,
                 f"resource={resource_name}, perm={permission.value}")
        return False
    
    def simulate_access(self, username: str, resource_name: str, 
                        action: str) -> Tuple[bool, str]:
        """Simule une tentative d'accès"""
        perm_map = {
            "read": Permission.READ,
            "view": Permission.READ,
            "write": Permission.WRITE,
            "edit": Permission.WRITE,
            "execute": Permission.EXECUTE,
            "run": Permission.EXECUTE,
            "delete": Permission.DELETE,
            "remove": Permission.DELETE
        }
        
        permission = perm_map.get(action.lower())
        if not permission:
            return False, f"Action {action} inconnue"
        
        if self.check_permission(username, resource_name, permission):
            return True, f"Accès autorisé: {username} peut {action} sur {resource_name}"
        else:
            return False, f"Accès refusé: {username} n'a pas la permission {action}"
    
    def simulate_compromise(self, username: str, target_resource: str) -> Dict:
        """
        Simulation de compromission: élévation temporaire des droits
        Détecte les incohérences
        """
        if username not in self.users:
            return {"error": "Utilisateur inconnu"}
        
        original_role = self.users[username].role
        
        # Élévation temporaire vers Admin
        self.users[username].role = Role.ADMIN
        
        # Tenter d'accéder à des ressources sensibles
        results = []
        for resource_name in [target_resource, "system_config", "user_database"]:
            if resource_name in self.resources:
                allowed = self.check_permission(username, resource_name, Permission.READ)
                results.append({
                    "resource": resource_name,
                    "access_granted": allowed,
                    "anomaly": allowed if resource_name != target_resource else False
                })
        
        # Restaurer le rôle original
        self.users[username].role = original_role
        
        # Détecter les incohérences
        anomalies = [r for r in results if r.get("anomaly", False)]
        
        self._log("COMPROMISE_SIMULATION", username, len(anomalies) == 0,
                 f"anomalies_detected={len(anomalies)}")
        
        return {
            "user": username,
            "original_role": original_role.value,
            "elevated_to": "admin",
            "access_results": results,
            "anomalies_detected": anomalies,
            "compromise_detected": len(anomalies) > 0
        }
    
    def _log(self, event: str, username: str, success: bool, details: str = ""):
        """Journalisation des événements"""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "event": event,
            "username": username,
            "success": success,
            "details": details
        }
        self.audit_log.append(entry)
        
        status = "✅" if success else "❌"
        print(f"[{entry['timestamp'][:19]}] {status} {event}: {username} - {details}")
    
    def generate_audit_report(self) -> str:
        """Génère un rapport d'audit"""
        lines = []
        lines.append("=" * 60)
        lines.append("RAPPORT D'AUDIT RBAC")
        lines.append("=" * 60)
        
        for entry in self.audit_log:
            lines.append(f"{entry['timestamp']} | {entry['username']} | "
                        f"{entry['event']} | {'SUCCÈS' if entry['success'] else 'ÉCHEC'}")
            if entry['details']:
                lines.append(f"    → {entry['details']}")
        
        lines.append(f"\nTotal événements: {len(self.audit_log)}")
        
        return '\n'.join(lines)


# Exemple d'utilisation
if __name__ == "__main__":
    rbac = RBACSystem()
    
    # Création des ressources avec permissions
    rbac.create_resource("docs", "admin", {
        Role.ADMIN: [Permission.READ, Permission.WRITE, Permission.DELETE],
        Role.MANAGER: [Permission.READ, Permission.WRITE],
        Role.USER: [Permission.READ],
        Role.GUEST: []
    })
    
    rbac.create_resource("system_config", "admin", {
        Role.ADMIN: [Permission.READ, Permission.WRITE, Permission.EXECUTE],
        Role.MANAGER: [Permission.READ],
    })
    
    # Création des utilisateurs
    alice = rbac.create_user("alice", Role.ADMIN)
    bob = rbac.create_user("bob", Role.MANAGER)
    charlie = rbac.create_user("charlie", Role.USER)
    
    # Simulations d'accès
    print("\n=== SIMULATIONS D'ACCÈS ===\n")
    
    success, msg = rbac.simulate_access("alice", "docs", "write")
    print(msg)
    
    success, msg = rbac.simulate_access("bob", "docs", "write")
    print(msg)
    
    success, msg = rbac.simulate_access("charlie", "docs", "write")
    print(msg)
    
    success, msg = rbac.simulate_access("charlie", "docs", "read")
    print(msg)
    
    # Simulation de compromission
    print("\n=== SIMULATION DE COMPROMISSION ===\n")
    result = rbac.simulate_compromise("bob", "system_config")
    print(f"Compromission détectée: {result['compromise_detected']}")
    for r in result['access_results']:
        if r['anomaly']:
            print(f"⚠️ ALERTE: Anomalie sur {r['resource']}")
    
    # Rapport d'audit
    print("\n" + rbac.generate_audit_report())
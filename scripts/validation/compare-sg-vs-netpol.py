#!/usr/bin/env python3
"""
compare-sg-vs-netpol.py — Cross-track comparison: AWS Security Groups vs K8s NetworkPolicies

Part of Defense-in-Depth-Priority Dual Track IaC
Compares Terraform security group rules with Kubernetes NetworkPolicies
to detect drift between Track 1 (TF+Ansible) and Track 2 (K3s+Flux).

Author: Matheus Cordeiro | GitHub: matheuscordeiro-cyber
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
import re


@dataclass
class SGRule:
    """Security Group Rule representation"""
    sg_id: str
    sg_name: str
    direction: str  # ingress/egress
    protocol: str
    from_port: int
    to_port: int
    cidr_blocks: List[str]
    ipv6_cidr_blocks: List[str]
    prefix_list_ids: List[str]
    security_groups: List[str]
    description: str
    source: str = "terraform"


@dataclass
class NetPolRule:
    """NetworkPolicy Rule representation"""
    namespace: str
    policy_name: str
    policy_type: str  # ingress/egress
    protocol: Optional[str]
    port: Optional[int]
    end_port: Optional[int]
    pod_selector: Dict
    namespace_selector: Dict
    ip_block: Dict
    source: str = "kubernetes"


class SGParser:
    """Parses Terraform state/plan for Security Groups"""
    
    def __init__(self, tf_dir: Path):
        self.tf_dir = tf_dir
    
    def parse_terraform_state(self) -> List[SGRule]:
        """Extract SG rules from terraform state"""
        try:
            result = subprocess.run(
                ["terraform", "show", "-json"],
                cwd=self.tf_dir,
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.returncode != 0:
                return []
            
            state = json.loads(result.stdout)
            return self._extract_sg_rules(state)
        except Exception as e:
            print(f"Error parsing terraform state: {e}", file=sys.stderr)
            return []
    
    def parse_terraform_plan(self, plan_file: Path) -> List[SGRule]:
        """Extract SG rules from terraform plan"""
        try:
            result = subprocess.run(
                ["terraform", "show", "-json", str(plan_file)],
                cwd=self.tf_dir,
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.returncode != 0:
                return []
            
            plan = json.loads(result.stdout)
            return self._extract_sg_rules(plan)
        except Exception as e:
            print(f"Error parsing terraform plan: {e}", file=sys.stderr)
            return []
    
    def _extract_sg_rules(self, data: Dict) -> List[SGRule]:
        """Extract SG rules from terraform JSON output"""
        rules = []
        
        def walk(obj):
            if isinstance(obj, dict):
                # Look for aws_security_group resources
                if obj.get("type") == "aws_security_group":
                    self._process_sg_resource(obj, rules)
                elif obj.get("type") == "aws_security_group_rule":
                    self._process_sg_rule_resource(obj, rules)
                
                for v in obj.values():
                    walk(v)
            elif isinstance(obj, list):
                for item in obj:
                    walk(item)
        
        walk(data)
        return rules
    
    def _process_sg_resource(self, resource: Dict, rules: List[SGRule]):
        """Process aws_security_group resource"""
        values = resource.get("values", {})
        sg_id = values.get("id", "")
        sg_name = values.get("name", "")
        
        # Ingress rules
        for ingress in values.get("ingress", []):
            rules.append(SGRule(
                sg_id=sg_id,
                sg_name=sg_name,
                direction="ingress",
                protocol=ingress.get("protocol", "-1"),
                from_port=ingress.get("from_port", 0),
                to_port=ingress.get("to_port", 0),
                cidr_blocks=ingress.get("cidr_blocks", []),
                ipv6_cidr_blocks=ingress.get("ipv6_cidr_blocks", []),
                prefix_list_ids=ingress.get("prefix_list_ids", []),
                security_groups=ingress.get("security_groups", []),
                description=ingress.get("description", "")
            ))
        
        # Egress rules
        for egress in values.get("egress", []):
            rules.append(SGRule(
                sg_id=sg_id,
                sg_name=sg_name,
                direction="egress",
                protocol=egress.get("protocol", "-1"),
                from_port=egress.get("from_port", 0),
                to_port=egress.get("to_port", 0),
                cidr_blocks=egress.get("cidr_blocks", []),
                ipv6_cidr_blocks=egress.get("ipv6_cidr_blocks", []),
                prefix_list_ids=egress.get("prefix_list_ids", []),
                security_groups=egress.get("security_groups", []),
                description=egress.get("description", "")
            ))
    
    def _process_sg_rule_resource(self, resource: Dict, rules: List[SGRule]):
        """Process aws_security_group_rule resource"""
        values = resource.get("values", {})
        rules.append(SGRule(
            sg_id=values.get("security_group_id", ""),
            sg_name=values.get("security_group_id", ""),  # Would need lookup
            direction=values.get("type", "ingress"),
            protocol=values.get("protocol", "-1"),
            from_port=values.get("from_port", 0),
            to_port=values.get("to_port", 0),
            cidr_blocks=values.get("cidr_blocks", []),
            ipv6_cidr_blocks=values.get("ipv6_cidr_blocks", []),
            prefix_list_ids=values.get("prefix_list_ids", []),
            security_groups=[values.get("source_security_group_id", "")] if values.get("source_security_group_id") else [],
            description=values.get("description", "")
        ))


class NetPolParser:
    """Parses Kubernetes NetworkPolicies"""
    
    def __init__(self, kubeconfig: str = None):
        self.kubeconfig = kubeconfig
    
    def parse_network_policies(self) -> List[NetPolRule]:
        """Extract NetworkPolicy rules from cluster"""
        try:
            cmd = ["kubectl", "get", "networkpolicies", "-A", "-o", "json"]
            if self.kubeconfig:
                cmd.extend(["--kubeconfig", self.kubeconfig])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                print(f"kubectl error: {result.stderr}", file=sys.stderr)
                return []
            
            data = json.loads(result.stdout)
            return self._extract_netpol_rules(data)
        except Exception as e:
            print(f"Error parsing network policies: {e}", file=sys.stderr)
            return []
    
    def _extract_netpol_rules(self, data: Dict) -> List[NetPolRule]:
        """Extract rules from NetworkPolicy objects"""
        rules = []
        
        for item in data.get("items", []):
            metadata = item.get("metadata", {})
            spec = item.get("spec", {})
            
            namespace = metadata.get("namespace", "default")
            policy_name = metadata.get("name", "")
            
            pod_selector = spec.get("podSelector", {})
            policy_types = spec.get("policyTypes", ["Ingress"])
            
            # Ingress rules
            if "Ingress" in policy_types:
                for ingress in spec.get("ingress", []):
                    ports = ingress.get("ports", [{}])
                    from_peers = ingress.get("from", [{}])
                    
                    for port_spec in ports:
                        protocol = port_spec.get("protocol", "TCP")
                        port = port_spec.get("port")
                        end_port = port_spec.get("endPort")
                        
                        for peer in from_peers:
                            rules.append(NetPolRule(
                                namespace=namespace,
                                policy_name=policy_name,
                                policy_type="ingress",
                                protocol=protocol,
                                port=port,
                                end_port=end_port,
                                pod_selector=pod_selector,
                                namespace_selector=peer.get("namespaceSelector", {}),
                                ip_block=peer.get("ipBlock", {})
                            ))
            
            # Egress rules
            if "Egress" in policy_types:
                for egress in spec.get("egress", []):
                    ports = egress.get("ports", [{}])
                    to_peers = egress.get("to", [{}])
                    
                    for port_spec in ports:
                        protocol = port_spec.get("protocol", "TCP")
                        port = port_spec.get("port")
                        end_port = port_spec.get("endPort")
                        
                        for peer in to_peers:
                            rules.append(NetPolRule(
                                namespace=namespace,
                                policy_name=policy_name,
                                policy_type="egress",
                                protocol=protocol,
                                port=port,
                                end_port=end_port,
                                pod_selector=pod_selector,
                                namespace_selector=peer.get("namespaceSelector", {}),
                                ip_block=peer.get("ipBlock", {})
                            ))
        
        return rules


class DriftComparator:
    """Compares SG rules with NetworkPolicy rules"""
    
    def __init__(self):
        self.matches = []
        self.sg_only = []
        self.netpol_only = []
    
    def compare(self, sg_rules: List[SGRule], netpol_rules: List[NetPolRule]) -> Dict:
        """Compare rules and find matches/differences"""
        # Simple comparison: match by port/protocol
        # In production, would need more sophisticated matching (CIDR ↔ ipBlock, SG refs ↔ namespaceSelector)
        
        sg_by_key = {}
        for rule in sg_rules:
            key = f"{rule.direction}:{rule.protocol}:{rule.from_port}-{rule.to_port}"
            if key not in sg_by_key:
                sg_by_key[key] = []
            sg_by_key[key].append(rule)
        
        netpol_by_key = {}
        for rule in netpol_rules:
            port_range = f"{rule.port or 0}-{rule.end_port or rule.port or 0}"
            key = f"{rule.policy_type}:{rule.protocol or 'TCP'}:{port_range}"
            if key not in netpol_by_key:
                netpol_by_key[key] = []
            netpol_by_key[key].append(rule)
        
        # Find matches
        all_keys = set(sg_by_key.keys()) | set(netpol_by_key.keys())
        
        for key in all_keys:
            sg_list = sg_by_key.get(key, [])
            np_list = netpol_by_key.get(key, [])
            
            if sg_list and np_list:
                self.matches.append({
                    "key": key,
                    "sg_count": len(sg_list),
                    "netpol_count": len(np_list),
                    "sg_rules": [asdict(r) for r in sg_list],
                    "netpol_rules": [asdict(r) for r in np_list]
                })
            elif sg_list:
                self.sg_only.append({
                    "key": key,
                    "count": len(sg_list),
                    "rules": [asdict(r) for r in sg_list]
                })
            elif np_list:
                self.netpol_only.append({
                    "key": key,
                    "count": len(np_list),
                    "rules": [asdict(r) for r in np_list]
                })
        
        return {
            "summary": {
                "total_sg_rules": len(sg_rules),
                "total_netpol_rules": len(netpol_rules),
                "matches": len(self.matches),
                "sg_only": len(self.sg_only),
                "netpol_only": len(self.netpol_only)
            },
            "matches": self.matches,
            "sg_only": self.sg_only,
            "netpol_only": self.netpol_only
        }
    
    def print_report(self, result: Dict):
        """Print human-readable comparison report"""
        summary = result["summary"]
        
        print("\n" + "="*70)
        print("  SECURITY GROUPS vs NETWORK POLICIES COMPARISON")
        print("="*70)
        print(f"\nTotal SG Rules:     {summary['total_sg_rules']}")
        print(f"Total NetPol Rules: {summary['total_netpol_rules']}")
        print(f"Matching Rules:     {summary['matches']}")
        print(f"SG Only:            {summary['sg_only']}")
        print(f"NetPol Only:        {summary['netpol_only']}")
        
        if result["matches"]:
            print("\n✅ MATCHING RULES (Port/Protocol):")
            for match in result["matches"][:10]:
                print(f"  {match['key']}: {match['sg_count']} SG rule(s) ↔ {match['netpol_count']} NetPol rule(s)")
        
        if result["sg_only"]:
            print("\n⚠️  SG RULES WITHOUT NETPOL EQUIVALENT:")
            for item in result["sg_only"][:10]:
                print(f"  {item['key']}: {item['count']} rule(s)")
                for rule in item["rules"][:3]:
                    cidrs = ", ".join(rule["cidr_blocks"]) if rule["cidr_blocks"] else "none"
                    sgs = ", ".join(rule["security_groups"]) if rule["security_groups"] else "none"
                    print(f"    {rule['sg_name']} ({rule['direction']}) → CIDR: {cidrs} | SG: {sgs}")
        
        if result["netpol_only"]:
            print("\n⚠️  NETPOL RULES WITHOUT SG EQUIVALENT:")
            for item in result["netpol_only"][:10]:
                print(f"  {item['key']}: {item['count']} rule(s)")
                for rule in item["rules"][:3]:
                    print(f"    {rule['namespace']}/{rule['policy_name']} ({rule['policy_type']})")
                    if rule["ip_block"]:
                        cidr = rule["ip_block"].get("cidr", "none")
                        print(f"      ipBlock: {cidr}")
        
        # Risk assessment
        print("\n" + "="*70)
        print("  RISK ASSESSMENT")
        print("="*70)
        
        high_risk = []
        for item in result["sg_only"]:
            for rule in item["rules"]:
                if "0.0.0.0/0" in rule["cidr_blocks"] and rule["direction"] == "ingress":
                    if rule["from_port"] in [22, 3389, 445, 1433, 3306, 5432]:
                        high_risk.append(f"SG {rule['sg_name']}: Port {rule['from_port']} open to 0.0.0.0/0")
        
        if high_risk:
            print("\n🔴 HIGH RISK - SG rules exposed to internet without NetPol equivalent:")
            for risk in high_risk:
                print(f"  - {risk}")
        else:
            print("\n🟢 No high-risk exposures detected")


def main():
    parser = argparse.ArgumentParser(
        description="Compare AWS Security Groups with Kubernetes NetworkPolicies"
    )
    parser.add_argument("--env", default="prod", help="Environment (dev/staging/prod)")
    parser.add_argument("--tf-dir", type=Path, required=True, help="Terraform directory")
    parser.add_argument("--kubeconfig", help="Kubeconfig path")
    parser.add_argument("--output", type=Path, help="Output JSON file")
    parser.add_argument("--plan-file", type=Path, help="Terraform plan file to analyze")
    
    args = parser.parse_args()
    
    print("🔍 Cross-Track Comparison: Security Groups vs NetworkPolicies")
    print(f"Environment: {args.env}")
    print(f"Terraform Dir: {args.tf_dir}")
    print("")
    
    # Parse Security Groups
    sg_parser = SGParser(args.tf_dir)
    
    if args.plan_file and args.plan_file.exists():
        sg_rules = sg_parser.parse_terraform_plan(args.plan_file)
        print(f"Parsed {len(sg_rules)} SG rules from plan file")
    else:
        sg_rules = sg_parser.parse_terraform_state()
        print(f"Parsed {len(sg_rules)} SG rules from state")
    
    # Parse NetworkPolicies
    np_parser = NetPolParser(args.kubeconfig)
    netpol_rules = np_parser.parse_network_policies()
    print(f"Parsed {len(netpol_rules)} NetworkPolicy rules from cluster")
    
    # Compare
    comparator = DriftComparator()
    result = comparator.compare(sg_rules, netpol_rules)
    comparator.print_report(result)
    
    # Save output
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with open(args.output, 'w') as f:
            json.dump(result, f, indent=2, default=str)
        print(f"\n📄 Detailed report saved to: {args.output}")
    
    # Exit code based on drift
    if result["summary"]["sg_only"] > 0 or result["summary"]["netpol_only"] > 0:
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
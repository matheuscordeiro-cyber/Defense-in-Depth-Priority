# Defense-in-Depth-Priority — Layered Defense Reference Architecture

[![Blue Team](https://img.shields.io/badge/Blue%20Team-Defensive%20Security-0078D4?style=for-the-badge&logo=shield&logoColor=white)](https://github.com/matheuscordeiro-cyber/Defense-in-Depth-Priority)
[![Defense in Depth](https://img.shields.io/badge/Defense%20in%20Depth-Layered%20Security-1E3A5F?style=for-the-badge&logo=fortinet&logoColor=white)](https://www.nist.gov)
[![Terraform](https://img.shields.io/badge/Terraform-AWS%20%7C%20Azure-7B42BC?style=for-the-badge&logo=terraform&logoColor=white)](https://terraform.io)
[![Ansible](https://img.shields.io/badge/Ansible-Hardening-EE0000?style=for-the-badge&logo=ansible&logoColor=white)](https://ansible.com)
[![CIS Benchmarks](https://img.shields.io/badge/CIS%20Benchmarks-2024-0078D4?style=for-the-badge)](https://cisecurity.org)
[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-2.0-00599C?style=for-the-badge&logo=nist&logoColor=white)](https://nist.gov/cyberframework)
[![License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/matheuscordeiro-cyber/Defense-in-Depth-Priority/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/matheuscordeiro-cyber/Defense-in-Depth-Priority/actions)

> **Arquitetura de referência de Defesa em Profundidade (DiD)** com 6 domínios, configs prontas (auditd, fail2ban, Suricata, WireGuard, ModSecurity), IaC (Terraform AWS/Azure), scripts de hardening Linux/Windows com simulação, backup e reversão. Projetado para **implementação incremental por prioridade de risco**.

---

## 🎯 Objetivo

## Evidências

Consulte `CHECKLIST-PRINTS.md` — **5 prints** no total:

| ID | Descrição | Arquivo |
|----|-----------|---------|
| 21 | Visão geral: camadas de defesa (perímetro -> rede) | 5-01-topologia-did.png |
| 22 | Work principal: Hardening Linux: SSH configurado | 5-02-ssh-hardening.png |
| 23 | Work principal: Sysmon ativo no Windows | 5-03-sysmon-windows.png |
| 24 | Work principal: login com MFA Duo | 5-04-mfa-duo.png |
| 25 | Resultado/validação: volume LUKS2 ativo | 5-05-lukc2-ativo.png |


Entregar um **kit de implementação priorizado** de controles defensivos em camadas, mapeados a frameworks atuais:

| Domínio | Controles-Chave | Framework | Prioridade |
|---------|----------------|-----------|------------|
| **1. Rede** | Segmentação, VLANs, VPN, DNSSEC, IPsec, IDS/IPS, WAF | NIST CSF Protect (PR.AC, PR.PT) | 🔴 Crítica |
| **2. Hosts** | Hardening Linux/Windows, auditd, fail2ban, EDR, kernel params | CIS Benchmarks, NIST CSF Protect (PR.IP) | 🔴 Crítica |
| **3. Identidade** | MFA, PAM, Just-In-Time, break-glass, secrets vault | NIST CSF Protect (PR.AC), CIS 5, 6 | 🔴 Crítica |
| **4. Dados** | Classificação, DLP, criptografia (rest/transit), backup 3-2-1, imutabilidade | NIST CSF Protect (PR.DS), ISO 27001 A.8 | 🟠 Alta |
| **5. Nuvem** | AWS/Azure baselines, IAM least-priv, SCPs, GuardDuty, Security Hub | CIS Cloud Benchmarks, NIST CSF Govern | 🟠 Alta |
| **6. Monitoramento** | SIEM, log centralization, detection rules, SOAR, MTTD/MTTR, threat hunting | NIST CSF Detect (DE.CM, DE.AE) | 🟠 Alta |

> ⚠️ **Implementação por camadas**: Comece pelo Domínio 1 (Rede) → 2 (Hosts) → 3 (Identidade). Cada camada reduz superfície antes da próxima. **Não pule camadas**.

---

## 🏗️ Modelo de Maturidade (5 Níveis)

```mermaid
flowchart TB
    L0[Level 0: Ad-hoc\nNenhum controle formal\nReativo apenas] --> L1
    L1[Level 1: Initial\nFirewall + AV básico\nLogs locais\nManual] --> L2
    L2[Level 2: Managed\nSegmentação + SIEM\nHardening baseline\nPlaybooks básicos] --> L3
    L3[Level 3: Defined\nDiD completa\nDetection-as-Code\nSOAR + Purple Team] --> L4
    L4[Level 4: Quantitatively Managed\nMétricas MTTD/MTTR\nRisk-based prioritization\nContinuous validation] --> L5
    L5[Level 5: Optimizing\nAdaptive defense\nAI-assisted hunting\nSupply chain security]
```

---

## 📁 Estrutura do Repositório

```text
Defense-in-Depth-Priority/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                    # CI: terraform validate, ansible lint, scripts test
│   │   ├── terraform-plan.yml        # Terraform plan + policy check (OPA)
│   │   ├── ansible-lint.yml          # Ansible lint + molecule test
│   │   ├── script-test.yml           # Scripts: shellcheck, bats, pytest
│   │   └── docs.yml                  # MkDocs + link check
│   ├── ISSUE_TEMPLATE/
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── mkdocs.yml
│   ├── index.md
│   ├── 00-visao-geral.md
│   ├── 01-arquitetura-rede.md
│   ├── 02-vlans-segmentacao.md
│   ├── 03-vpn-wireguard.md
│   ├── 04-ids-suricata.md
│   ├── 05-waf-modsecurity.md
│   ├── 06-dnssec.md
│   ├── 07-ipsec.md
│   ├── 08-hardening-linux.md
│   ├── 09-hardening-windows.md
│   ├── 10-edr-config.md
│   ├── 11-identidade-mfa.md
│   ├── 12-pam-jit.md
│   ├── 13-secrets-vault.md
│   ├── 14-classificacao-dados.md
│   ├── 15-dlp.md
│   ├── 16-criptografia.md
│   ├── 17-backup-321.md
│   ├── 18-aws-baseline.md
│   ├── 19-azure-baseline.md
│   ├── 20-deteccao-sigma.md
│   ├── 21-soar-playbooks.md
│   ├── 22-metricas-mttd-mttr.md
│   ├── 23-purple-team.md
│   ├── 24-supply-chain.md
│   ├── 25-maturidade.md
│   ├── 26-priorizacao.md
│   └── 27-matriz-controles.md
├── configs/
│   ├── network/
│   │   ├── pfSense/                  # XML backups + scripts
│   │   ├── nftables/                 # nftables rulesets (Linux host firewall)
│   │   │   ├── base.nft
│   │   │   ├── docker.nft
│   │   │   ├── k8s.nft
│   │   │   └── README.md
│   │   ├── wireguard/
│   │   │   ├── wg0.conf.template
│   │   │   ├── peer-template.conf
│   │   │   └── README.md
│   │   ├── suricata/
│   │   │   ├── suricata.yaml
│   │   │   ├── threshold.config
│   │   │   ├── rules/
│   │   │   └── eve-output.yaml
│   │   ├── modsecurity/
│   │   │   ├── modsecurity.conf
│   │   │   ├── crs-setup.conf
│   │   │   └── custom-rules/
│   │   └── dns/
│   │       ├── unbound.conf (DNSSEC validating resolver)
│   │       └── ksk-zsk-rollover.sh
│   ├── host/
│   │   ├── linux/
│   │   │   ├── auditd/
│   │   │   │   ├── audit.rules.d/
│   │   │   │   │   ├── 30-stig.rules
│   │   │   │   │   ├── 40-cis.rules
│   │   │   │   │   └── 50-custom.rules
│   │   │   │   └── auditd.conf
│   │   │   ├── fail2ban/
│   │   │   │   ├── jail.local
│   │   │   │   ├── filter.d/
│   │   │   │   └── action.d/
│   │   │   ├── sysctl/
│   │   │   │   ├── 99-security.conf
│   │   │   │   └── 99-network.conf
│   │   │   ├── ssh/
│   │   │   │   ├── sshd_config.hardened
│   │   │   │   └── sshd_config.minimal
│   │   │   ├── pam/
│   │   │   │   ├── system-auth
│   │   │   │   ├── password-auth
│   │   │   │   └── faillock.conf
│   │   │   ├── logrotate/
│   │   │   │   └── security-logs
│   │   │   └── systemd/
│   │   │       ├── hardened-services.conf
│   │   │       └── mask-unused.services
│   │   └── windows/
│   │       ├── sysmon/
│   │       │   └── sysmon-config-14.xml
│   │       ├── audit-policy/
│   │       │   ├── auditpol.cfg
│   │       │   └── sacl-baseline.csv
│   │       ├── defender/
│   │       │   ├── defender-atp-onboarding.ps1
│   │       │   └── attack-surface-reduction.xml
│   │       ├── applocker/
│   │       │   └── applocker-policy.xml
│   │       └── firewall/
│   │           ├── windows-firewall-rules.ps1
│   │           └── netsh-export.wfw
│   ├── identity/
│   │   ├── mfa/
│   │   │   ├── duo-pam.conf
│   │   │   ├── google-authenticator.pam
│   │   │   └── yubikey-pam.conf
│   │   ├── vault/
│   │   │   ├── vault.hcl
│   │   │   ├── policies/
│   │   │   └── k8s-auth/
│   │   └── jit/
│   │       ├── ssh-ca/
│   │       └── pam-ssh-agent-auth/
│   ├── data/
│   │   ├── encryption/
│   │   │   ├── luks2-template.sh
│   │   │   ├── veracrypt-container.sh
│   │   │   ├── age-encryption.sh
│   │   │   └── sops-config.yaml
│   │   ├── dlp/
│   │   │   ├── regex-patterns.yaml
│   │   │   └── icap-client.conf
│   │   └── backup/
│   │       ├── borgmatic.yaml
│   │       ├── restic-repo.init
│   │       └── immutability-policy.json
│   └── cloud/
│       ├── aws/
│       │   ├── security-hub-standards.yaml
│       │   ├── guardduty-findings-filter.yaml
│       │   ├── config-rules/
│       │   └── scp-examples/
│       └── azure/
│           ├── defender-for-cloud.yaml
│           ├── policy-definitions/
│           └── sentinel-workspace.yaml
├── iac/
│   ├── terraform/
│   │   ├── aws-baseline/
│   │   │   ├── main.tf
│   │   │   ├── variables.tf
│   │   │   ├── outputs.tf
│   │   │   ├── versions.tf
│   │   │   ├── providers.tf
│   │   │   ├── modules/
│   │   │   │   ├── vpc/
│   │   │   │   ├── security-groups/
│   │   │   │   ├── iam/
│   │   │   │   ├── kms/
│   │   │   │   ├── cloudtrail/
│   │   │   │   ├── guardduty/
│   │   │   │   ├── security-hub/
│   │   │   │   ├── config/
│   │   │   │   ├── backup/
│   │   │   │   └── waf/
│   │   │   ├── environments/
│   │   │   │   ├── dev/
│   │   │   │   ├── staging/
│   │   │   │   └── prod/
│   │   │   └── README.md
│   │   ├── azure-baseline/
│   │   │   ├── main.tf
│   │   │   ├── variables.tf
│   │   │   ├── outputs.tf
│   │   │   ├── modules/
│   │   │   │   ├── vnet/
│   │   │   │   ├── nsg/
│   │   │   │   ├── key-vault/
│   │   │   │   ├── monitor/
│   │   │   │   ├── defender/
│   │   │   │   ├── policy/
│   │   │   │   └── sentinel/
│   │   │   └── README.md
│   │   └── modules/                  # Módulos compartilhados
│   │       ├── network/
│   │       ├── security/
│   │       ├── monitoring/
│   │       └── backup/
│   └── ansible/
│       ├── playbooks/
│       │   ├── linux-hardening.yml
│       │   ├── windows-hardening.yml
│       │   ├── network-device.yml
│       │   ├── siem-deploy.yml
│       │   └── backup-verify.yml
│       ├── roles/
│       │   ├── linux-cis/
│       │   ├── windows-cis/
│       │   ├── auditd/
│       │   ├── fail2ban/
│       │   ├── suricata/
│       │   ├── modsecurity/
│   │       ├── wireguard/
│   │       ├── vault/
│   │       └── backup/
│       ├── inventory/
│       │   ├── development/
│       │   ├── staging/
│       │   └── production/
│       ├── group_vars/
│       │   ├── all.yml
│       │   ├── linux.yml
│       │   └── windows.yml
│       └── molecule/
│           └── default/
├── scripts/
│   ├── linux/
│   │   ├── hardening/
│   │   │   ├── 01-preflight-check.sh      # Verifica pré-requisitos
│   │   │   ├── 02-kernel-params.sh        # sysctl security
│   │   │   ├── 03-ssh-hardening.sh        # sshd_config + keys
│   │   │   ├── 04-auditd-setup.sh         # auditd rules + service
│   │   │   ├── 05-fail2ban-setup.sh       # fail2ban + custom filters
│   │   │   ├── 06-pam-faillock.sh         # Account lockout
│   │   │   ├── 07-filesystem-acls.sh      # Mount options, ACLs
│   │   │   ├── 08-package-audit.sh        # RPM/Deb verification
│   │   │   ├── 09-service-minimization.sh # systemd mask/unmask
│   │   │   ├── 10-logging-forward.sh      # rsyslog/journald → SIEM
│   │   │   ├── 11-crypto-policies.sh      # update-crypto-policies
│   │   │   ├── 12-grub-password.sh        # Bootloader password
│   │   │   ├── 13-kernel-module-block.sh  # modprobe blacklist
│   │   │   ├── 14-entropy-check.sh        # rngd, haveged
│   │   │   └── 99-postflight-report.sh    # Relatório final
│   │   ├── simulation/
│   │   │   ├── simulate-hardening.sh      # Dry-run + diff
│   │   │   └── rollback-hardening.sh      # Reversão automática
│   │   └── backup/
│   │       ├── borg-backup.sh
│   │       ├── restic-backup.sh
│   │       └── verify-restore.sh
│   ├── windows/
│   │   ├── hardening/
│   │   │   ├── 01-preflight-check.ps1
│   │   │   ├── 02-audit-policy.ps1
│   │   │   ├── 03-sysmon-install.ps1
│   │   │   ├── 04-defender-config.ps1
│   │   │   ├── 05-applocker-config.ps1
│   │   │   ├── 06-firewall-rules.ps1
│   │   │   ├── 07-smb-hardening.ps1
│   │   │   ├── 08-rdp-hardening.ps1
│   │   │   ├── 09-powershell-constrained.ps1
│   │   │   ├── 10-wdigest-disable.ps1
│   │   │   ├── 11-lm-ntlm-block.ps1
│   │   │   └── 99-postflight-report.ps1
│   │   ├── simulation/
│   │   │   ├── simulate-hardening.ps1
│   │   │   └── rollback-hardening.ps1
│   │   └── backup/
│   │       ├── wbadmin-backup.ps1
│   │       └── verify-restore.ps1
│   ├── cloud/
│   │   ├── aws-baseline-deploy.sh
│   │   ├── azure-baseline-deploy.sh
│   │   └── drift-detection.sh
│   └── validation/
│       ├── cis-audit.sh                   # CIS Benchmark audit (Linux)
│       ├── cis-audit.ps1                  # CIS Benchmark audit (Windows)
│       ├── nist-csf-assessment.py         # NIST CSF 2.0 self-assessment
│       ├── maturity-model.py              # DiD maturity scoring
│       └── detection-coverage.py          # MITRE ATT&CK coverage
├── detections/
│   ├── sigma/
│   │   ├── network/
│   │   ├── host/
│   │   ├── cloud/
│   │   └── correlation/
│   └── yara/
├── playbooks/
│   ├── shuffle/
│   └── thehive/
├── docs/images/                        # Diagramas (Mermaid/PNG)
├── images/                             # Evidências (prints) — .gitkeep
├── CHECKLIST-PRINTS.md                 # 30 prints obrigatórios
├── .pre-commit-config.yaml
├── .gitignore
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                             # MIT
└── README.md
```

---

## 🛠️ Stack de Versões (Pinadas)

| Componente | Versão | Notas |
|------------|--------|-------|
| **Terraform** | 1.9+ | AWS provider 5.x, Azure provider 3.x |
| **Ansible** | 2.16+ (core 2.16) | Collections: `cisagov.cis_linux`, `microsoft.windows` |
| **Linux Kernel** | 6.6+ LTS / 6.10+ | Configs testadas em Ubuntu 22.04/24.04, RHEL 9, Debian 12 |
| **Windows** | 10 22H2 / 11 23H2 / Server 2022/2025 | PowerShell 7.4+ |
| **auditd** | 3.1+ | Rules STIG + CIS |
| **fail2ban** | 1.1+ | Custom filters para SSH, HTTP, SMTP, DB |
| **Suricata** | 7.0.8 | IDS/IPS inline + Eve JSON |
| **ModSecurity** | 3.0.10 + CRS 4.0 | WAF para nginx/Apache |
| **WireGuard** | 1.0.20240617 | Kernel module + tools |
| **nftables** | 1.0.9 | Linux host firewall (substitui iptables) |
| **Sysmon** | 14.16 | SwiftOnSecurity config |
| **Microsoft Defender** | ATP/EDR | Onboarding + ASR rules |
| **AppLocker** | Built-in | Policy XML export/import |
| **CIS Benchmarks** | 2024 releases | Linux L1/L2, Windows L1/L2, K8s, Cloud |
| **NIST CSF** | 2.0 | 6 funções (Govern adicionado) |
| **MITRE ATT&CK** | v16 | Enterprise matrix |
| **Sigma** | Spec 2.1.0 | Detection-as-Code |
| **YARA** | YARA-X 1.25.0 | Malware/file detection |
| **Python** | 3.11+ | Scripts de validação |
| **Vault** | 1.16+ | HashiCorp Vault (secrets) |

---

## 📋 Evidências

Consulte [`CHECKLIST-PRINTS.md`](CHECKLIST-PRINTS.md) — **5 prints** no total:

| # | Descrição | Arquivo |
|---|-----------|---------|
| 1 | Visão geral: Topologia DiD (pfSense VLANs VPN DNSSEC IPsec) | ![5-01-topologia-did](docs/img/5-01-topologia-did.png) |
| 2 | Work principal: Hardening Linux: auditd + sysctl + SSH | ![5-02-hardening-linux](docs/img/5-02-hardening-linux.png) |
| 3 | Work principal: Hardening Windows: Sysmon 14 + Defender ASR + GPO | ![5-03-hardening-windows](docs/img/5-03-hardening-windows.png) |
| 4 | Work principal: Identidade: MFA Duo + PAM + JIT SSH | ![5-04-identidade-mfa-jit](docs/img/5-04-identidade-mfa-jit.png) |
| 5 | Resultado/validação: Criptografia: LUKS2 + age/sops + Backup 3-2-1 imutável | ![5-05-criptografia-backup](docs/img/5-05-criptografia-backup.png) |

> **Importante**: A imagem só aparece quando o arquivo real for salvo (tamanho > 0).  
> Os nomes ficam no CSV e nos links acima. Para marcar como concluído, coloque o print  
> sanitizado (IPs RFC1918, sem credenciais reais) com tamanho maior que zero.  
> Use retângulo preto sólido para ocultar dados sensíveis — **não use blur**.

---

## 🚀 Implementação Priorizada (Ordem Recomendada)

### Fase 1: Fundação (Semanas 1-2) — **Crítico**
```bash
# 1. Segmentação de rede (pfSense/nftables)
cd configs/network/pfSense && ./apply-vlans.sh
cd configs/network/nftables && ./apply-base.sh

# 2. VPN WireGuard (acesso admin seguro)
cd configs/network/wireguard && ./deploy-server.sh

# 3. Hardening Linux base (auditd, fail2ban, sysctl, SSH)
cd scripts/linux/hardening && ./simulate-hardening.sh --all
# Revisar diff → ./01-preflight-check.sh && ./02-kernel-params.sh ... ./99-postflight-report.sh

# 4. Hardening Windows base (Audit Policy, Sysmon, Defender)
cd scripts/windows/hardening && .\simulate-hardening.ps1 -All
# Revisar diff → .\01-preflight-check.ps1 ... .\99-postflight-report.ps1
```

### Fase 2: Identidade & Acesso (Semanas 3-4) — **Crítico**
```bash
# 5. MFA (Duo/Google Authenticator/YubiKey PAM)
cd configs/identity/mfa && ./deploy-mfa.sh

# 6. Secrets Vault (HashiCorp Vault + policies)
cd configs/identity/vault && ./init-vault.sh

# 7. Just-In-Time SSH (SSH CA + pam_ssh_agent_auth)
cd configs/identity/jit && ./setup-jit.sh
```

### Fase 3: Dados & Criptografia (Semanas 5-6) — **Alto**
```bash
# 8. Criptografia em repouso (LUKS2, age, sops)
cd configs/data/encryption && ./setup-luks2.sh && ./setup-age.sh && ./setup-sops.sh

# 9. Backup 3-2-1 imutável (borgmatic/restic + policy)
cd configs/data/backup && ./init-repo.sh && ./setup-immutability.sh

# 10. DLP (regex patterns + ICAP)
cd configs/data/dlp && ./deploy-dlp.sh
```

### Fase 4: Nuvem (Semanas 7-8) — **Alto**
```bash
# 11. AWS Baseline (Terraform)
cd iac/terraform/aws-baseline/environments/prod
terraform init && terraform plan && terraform apply

# 12. Azure Baseline (Terraform)
cd iac/terraform/azure-baseline/environments/prod
terraform init && terraform plan && terraform apply
```

### Fase 5: Monitoramento & Detecção (Semanas 9-10) — **Alto**
```bash
# 13. SIEM (Wazuh) - ver homelab-network-defense
# 14. Detection-as-Code (Sigma 2.1 + YARA-X) - ver cybersec-automation-dev
# 15. SOAR (Shuffle) + Case Mgmt (TheHive) - ver homelab-network-defense
# 16. Métricas MTTD/MTTR + Purple Team
cd scripts/validation && python detection-coverage.py --mitre v16 --sigma detections/sigma/
cd docs && cat 23-purple-team.md
```

### Fase 6: Validação Contínua (Contínuo)
```bash
# 17. CIS Benchmark Audit (mensal)
./scripts/validation/cis-audit.sh --level L1 --output cis-report.json

# 18. NIST CSF 2.0 Self-Assessment (trimestral)
python scripts/validation/nist-csf-assessment.py --output csf-report.json

# 19. Drift Detection (semanal - cloud)
./scripts/cloud/drift-detection.sh --aws --azure

# 20. Detection Gap Analysis (mensal)
python scripts/validation/detection-coverage.py --mitre v16 --output gaps.json
```

---

## 🔄 Dual Track IaC — Terraform+Ansible E K3s+Flux GitOps (Novo)

Este projeto implementa **duas trilhas paralelas de Infrastructure as Code** para máxima flexibilidade:

### 🛤️ Track 1: Terraform + Ansible (Tradicional)
**Público**: Teams com infraestrutura VM/bare-metal, clouds tradicionais  
**Foco**: Provisionamento declarativo + configuração imperativa

```
iac/terraform/                    # Provisionamento cloud/infra
├── aws-baseline/                 # AWS multi-account baseline
├── azure-baseline/               # Azure landing zone
└── modules/                      # Módulos compartilhados (network, security, monitoring, backup)

iac/ansible/                      # Configuração de hosts
├── playbooks/                    # Playbooks principais
├── roles/                        # Roles reutilizáveis (cis_linux, auditd, fail2ban, etc.)
├── inventory/                    # Inventários por ambiente
├── group_vars/                   # Variáveis por grupo
└── molecule/                     # Testes de integração
```

**Fluxo**: `terraform apply` → `ansible-playbook` → validação

### 🛤️ Track 2: K3s + Flux GitOps (Cloud-Native)
**Público**: Teams Kubernetes-first, edge computing, GitOps workflows  
**Foco**: Cluster management declarativo, continuous delivery

```
iac/gitops/
├── clusters/                     # Definição de clusters (dev/staging/prod)
│   ├── dev/
│   │   ├── cluster.yaml          # Cluster API / K3s config
│   │   ├── flux-system/          # Flux bootstrap
│   │   └── kustomization.yaml
│   ├── staging/
│   └── prod/
├── apps/                         # Aplicações via Helm/Kustomize
│   ├── security/
│   │   ├── falco/                # Runtime security
│   │   ├── kyverno/              # Policy engine
│   │   ├── cert-manager/         # TLS certificates
│   │   └── vault/                # Secrets management
│   ├── monitoring/
│   │   ├── prometheus-stack/     # Prometheus + Grafana + Alertmanager
│   │   ├── loki/                 # Log aggregation
│   │   └── tempo/                # Distributed tracing
│   ├── network/
│   │   ├── cilium/               # CNI + NetworkPolicy + Hubble
│   │   ├── metallb/              # LoadBalancer (bare-metal)
│   │   └── ingress-nginx/        # Ingress controller
│   └── backup/
│       └── velero/               # K8s backup/restore
├── infrastructure/               # Infraestrutura como CRDs
│   ├── crossplane/               # Crossplane providers (AWS, Azure, GCP)
│   └── cluster-api/              # Cluster API para provisionamento
└── flux-system/                  # Flux controllers + sources + kustomizations
```

**Fluxo**: `git push` → Flux reconciles → Cluster converges

---

### 🎯 Por Que Dual Track?

| Cenário | Track Recomendado | Justificativa |
|---------|-------------------|---------------|
| VMs on-prem / bare-metal | **Track 1** | Terraform + Ansible nativo |
| AWS/Azure/GCP tradicional | **Track 1** | Providers maduros, state management |
| Kubernetes-first / Cloud-native | **Track 2** | GitOps nativo, self-healing |
| Edge / Disconnected | **Track 2** | K3s leve, Flux offline-sync |
| Híbrido (VMs + K8s) | **Ambos** | Terraform para infra, GitOps para apps |
| Migração VM → K8s | **Track 1 → 2** | Estrangulamento gradual |

---

### 🔧 Ferramentas de Bridge (Track 1 ↔ Track 2)

```bash
# Terraform → K8s (via Crossplane)
cd iac/gitops/infrastructure/crossplane
kubectl apply -f provider-aws.yaml
kubectl apply -f vpc-claim.yaml  # Cria VPC via K8s CRD

# Ansible → K8s (via Operator)
cd iac/ansible/roles/k8s-operator
ansible-playbook deploy-operator.yml

# Validação cruzada
./scripts/validation/cross-track-drift.sh --track1 iac/terraform --track2 iac/gitops
```

---

### 📋 Matriz de Capacidades

| Capacidade | Track 1 (TF+Ansible) | Track 2 (K3s+Flux) |
|------------|---------------------|-------------------|
| **Provisionamento Cloud** | ✅ Terraform providers | ✅ Crossplane / Cluster API |
| **Config Management** | ✅ Ansible roles | ✅ Kyverno / Helm values |
| **Policy Enforcement** | ✅ OPA + Ansible | ✅ Kyverno / Gatekeeper |
| **Secrets Management** | ✅ Vault + Ansible | ✅ Vault CSI / External Secrets |
| **Drift Detection** | ✅ `drift-detection.sh` | ✅ Flux reconciliation + `kubectl diff` |
| **Rollback** | ✅ Terraform state + Ansible | ✅ Git revert + Flux rollback |
| **Air-gapped** | ✅ Ansible offline | ✅ Flux offline + K3s airgap |
| **Multi-cluster** | ⚠️ Complexo | ✅ Nativo (Cluster API) |
| **GitOps Native** | ❌ | ✅ Flux CD |
| **Supply Chain Security** | ✅ cosign/slsa | ✅ cosign + Kyverno verify |

---

### 🚀 Quickstart Dual Track

#### Track 1: Terraform + Ansible
```bash
# AWS Baseline
cd iac/terraform/aws-baseline/environments/prod
terraform init && terraform plan && terraform apply

# Ansible Hardening
cd iac/ansible
ansible-playbook -i inventory/production playbooks/linux-hardening.yml --check
ansible-playbook -i inventory/production playbooks/linux-hardening.yml
```

#### Track 2: K3s + Flux
```bash
# Bootstrap cluster
k3s cluster create did-cluster --config iac/gitops/clusters/dev/cluster.yaml

# Bootstrap Flux
flux bootstrap github \
  --owner=matheuscordeiro-cyber \
  --repository=Defense-in-Depth-Priority \
  --path=iac/gitops/clusters/dev \
  --personal

# Deploy apps
flux reconcile kustomization security -n flux-system
flux reconcile kustomization monitoring -n flux-system
```

---

### 🔍 Drift Detection & Reconciliação

```bash
#!/bin/bash
# scripts/validation/cross-track-drift.sh

# Track 1: Terraform drift
cd iac/terraform/aws-baseline/environments/prod
terraform plan -detailed-exitcode -out=tfplan.out
if [ $? -eq 2 ]; then
    echo "⚠️ Drift detected in Track 1"
    terraform show -json tfplan.out | jq -r '.resource_changes[] | select(.change.actions[] | contains("update")) | .address'
fi

# Track 2: Flux drift
flux get kustomizations -n flux-system -o json | jq -r '.[] | select(.status.conditions[]?.status == "False") | .metadata.name'

# Cross-track: Compare security groups vs NetworkPolicies
python scripts/validation/compare-sg-vs-netpol.py
```

---

## 🔬 Matriz de Controles (Resumo)

| Controle | Domínio | CIS v8.1 | NIST CSF 2.0 | ISO 27001:2022 | MITRE ATT&CK | Status |
|----------|---------|----------|--------------|----------------|--------------|--------|
| Network Segmentation | Rede | 12.1, 12.2 | PR.AC-5, PR.PT-4 | A.13.1 | T1021, T1080 | ✅ Config |
| VPN (WireGuard) | Rede | 12.3 | PR.AC-3 | A.13.2 | T1021.004 | ✅ Config |
| IDS/IPS (Suricata) | Rede | 8.2, 12.4 | DE.CM-1, DE.CM-4 | A.12.4 | T1059, T1049 | ✅ Config |
| WAF (ModSecurity) | Rede | 8.3, 13.1 | PR.PT-5 | A.14.2 | T1190 | ✅ Config |
| DNSSEC | Rede | 12.5 | PR.PT-3 | A.13.1 | T1568 | ✅ Config |
| Linux Hardening | Hosts | 1.1-1.9, 2.1-2.5 | PR.IP-1, PR.IP-2 | A.8.1, A.12.1 | T1068, T1059 | ✅ Scripts |
| Windows Hardening | Hosts | 1.1-1.9, 2.1-2.5 | PR.IP-1, PR.IP-2 | A.8.1, A.12.1 | T1068, T1059 | ✅ Scripts |
| Auditd | Hosts | 8.1, 8.2 | DE.CM-1, DE.CM-3 | A.12.4 | T1003, T1005 | ✅ Config |
| Fail2ban | Hosts | 5.1, 5.2 | PR.AC-7 | A.9.4 | T1110 | ✅ Config |
| Sysmon | Hosts | 8.5 | DE.CM-1 | A.12.4 | T1059, T1003 | ✅ Config |
| MFA | Identidade | 5.3, 6.3 | PR.AC-1, PR.AC-7 | A.9.2, A.9.3 | T1078 | ✅ Config |
| PAM/JIT | Identidade | 5.4 | PR.AC-4 | A.9.2 | T1078, T1080 | ✅ Config |
| Vault | Identidade | 5.5 | PR.AC-4, PR.DS-1 | A.9.2, A.10.1 | T1555 | ✅ Config |
| Encryption (Rest) | Dados | 3.4, 3.5 | PR.DS-1, PR.DS-2 | A.10.1 | T1005 | ✅ Config |
| Backup 3-2-1 | Dados | 11.1, 11.2 | PR.IP-4, RC.RP-1 | A.12.3 | T1485 | ✅ Config |
| DLP | Dados | 13.1, 13.2 | PR.DS-5 | A.8.2 | T1041 | ✅ Config |
| AWS Baseline | Nuvem | Cloud 1-8 | GV.OC-1, PR.IP-3 | A.8.1, A.14.2 | T1530 | ✅ IaC |
| Azure Baseline | Nuvem | Cloud 1-8 | GV.OC-1, PR.IP-3 | A.8.1, A.14.2 | T1530 | ✅ IaC |
| Sigma Rules | Monitor | 8.2, 8.5 | DE.CM-1, DE.AE-1 | A.12.4 | T1190, T1059 | ✅ Rules |
| SOAR | Monitor | 17.1, 17.2 | RS.RP-1, RS.AN-1 | A.16.1 | T1080 | ✅ Playbooks |
| MTTD/MTTR | Monitor | 17.3 | DE.AE-2, RS.MA-1 | A.16.1 | - | ✅ Metrics |

---

## 🛡️ Referenciais Normativos

- **NIST CSF 2.0** — 6 funções (Govern, Identify, Protect, Detect, Respond, Recover)
- **NIST SP 800-53 Rev. 5** — Controles de segurança e privacidade
- **CIS Controls v8.1** — 18 controles, IG1/IG2/IG3
- **CIS Benchmarks 2024** — Linux, Windows, Kubernetes, Cloud Providers
- **ISO/IEC 27001:2022 + Amd 1:2024** — SGSI, Anexo A (93 controles)
- **MITRE ATT&CK v16** — Enterprise, Mobile, ICS matrices
- **PCI-DSS v4.0.1** — Requisitos 1-12 (especialmente 1, 2, 3, 7, 8, 10, 11, 12)
- **LGPD (Lei 13.709/2018)** — Art. 46 (segurança), Art. 48 (incidentes)

---

## ⚠️ Limitações e Ética

- **Implementação incremental**: Não aplique todos os scripts de uma vez. Teste em staging.
- **Simulação obrigatória**: Use `simulate-hardening.sh/.ps1` antes de executar. Revisão de diff é obrigatória.
- **Rollback automático**: Cada script de hardening tem contraparte de rollback. Teste o rollback antes de aplicar em produção.
- **Snapshots/Backups**: VM snapshot + backup de config antes de qualquer mudança.
- **Ambiente isolado**: Lab redes RFC1918. Cloud: contas de teste/sandbox, não produção.
- **Dados sensíveis**: Nunca commite chaves, segredos, certificados, IPs reais, hostnames de produção.
- **Autorização**: Hardening em sistemas de terceiros requer autorização escrita.
- **Não certificação**: Configs apoiam conformidade; não substituem auditoria formal.

---

## 🤝 Contribuindo

1. Fork → branch `feat/novo-controle` ou `fix/hardening-script` ou `docs/melhoria`
2. Commits convencionais (`feat:`, `fix:`, `docs:`, `config:`, `script:`, `iac:`)
3. CI deve passar:
   - `terraform fmt -check` + `terraform validate` + `opa policy check`
   - `ansible-lint` + `molecule test`
   - `shellcheck` (bash) + `bats` (script tests)
   - `ruff` + `pytest` (python validation scripts)
   - `powershell-script-analyzer` (Windows scripts)
   - `mkdocs build` + link check
4. PR com descrição: controle, framework, teste realizado, rollback validado

Veja [`CONTRIBUTING.md`](CONTRIBUTING.md).

---

## 🔒 Segurança

- Reporte questões via [`SECURITY.md`](SECURITY.md)
- CI valida: secrets (truffleHog), IaC (checkov/terraform-compliance), scripts (shellcheck/PSAnalyzer), supply chain (cosign/slsa)

---

## 📄 Licença

MIT — veja [`LICENSE`](LICENSE).

---

## 👤 Autor

**Matheus Cordeiro** — [GitHub](https://github.com/matheuscordeiro-cyber) | [LinkedIn](https://linkedin.com/in/matheuscordeiro-cyber)

> *"Defense in depth is not about buying more tools. It's about layering controls so that failure of one does not mean failure of all."* — NSA/CISA Defense in Depth Guide
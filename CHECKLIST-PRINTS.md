# Checklist de Evidências — Projeto 5: Defense-in-Depth-Priority

**Total: 5 prints** | Fonte da verdade: `Solution/TRACKER_PRINTS.csv` (IDs 21-25)

---

|| ID | Descrição | Arquivo Esperado | Status |
|----|-----------|------------------|--------|
| 21 | Visão geral: camadas de defesa (perímetro, rede, host, identidade, dados) | `Defense-in-Depth-Priority/images/5-01-topologia-did.png` | ✅ concluido |
| 22 | Work principal: Hardening Linux: SSH configurado | `Defense-in-Depth-Priority/images/5-02-ssh-hardening.png` | ✅ concluido |
| 23 | Work principal: Sysmon ativo no Linux | `Defense-in-Depth-Priority/images/5-03-sysmon-linux-ativo.png` | ✅ concluido |
| 24 | Work principal: login com MFA Duo | `Defense-in-Depth-Priority/images/5-04-mfa-duo.png` | ✅ concluido |
| 25 | Resultado/validação: volume LUKS2 ativo | `Defense-in-Depth-Priority/images/5-05-luks2-ativo.png` | ✅ concluido |

---

**Regras:**
- Usa infra do Projeto 1 (pfSense, Ubuntu Server 192.168.1.13)
- **ID 23 é Sysmon for Linux** (não Windows) — `systemctl status sysmon`
- Sanitize: IPs, chaves, integration keys (retângulo preto sólido)
- Ferramentas: Terraform, Ansible, AWS/Azure CLI lab
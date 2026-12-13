#!/usr/bin/env bash
# cross-track-drift.sh — Drift detection across Track 1 (TF+Ansible) and Track 2 (K3s+Flux)
# Part of Defense-in-Depth-Priority Dual Track IaC
# Author: Matheus Cordeiro | GitHub: matheuscordeiro-cyber

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

TRACK1_TERRAFORM="${PROJECT_ROOT}/iac/terraform"
TRACK1_ANSIBLE="${PROJECT_ROOT}/iac/ansible"
TRACK2_GITOPS="${PROJECT_ROOT}/iac/gitops"

ENVIRONMENT="${1:-prod}"
VERBOSE="${2:-false}"

log_info() { echo -e "${BLUE}[INFO]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }
log_success() { echo -e "${GREEN}[OK]${NC} $*"; }

check_prereqs() {
    local missing=()
    command -v terraform >/dev/null 2>&1 || missing+=("terraform")
    command -v ansible >/dev/null 2>&1 || missing+=("ansible")
    command -v kubectl >/dev/null 2>&1 || missing+=("kubectl")
    command -v flux >/dev/null 2>&1 || missing+=("flux")
    command -v jq >/dev/null 2>&1 || missing+=("jq")
    
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_error "Missing prerequisites: ${missing[*]}"
        return 1
    fi
    log_success "All prerequisites found"
    return 0
}

track1_terraform_drift() {
    log_info "Checking Track 1 (Terraform) drift for environment: $ENVIRONMENT"
    
    local drift_found=false
    local tf_dirs=(
        "$TRACK1_TERRAFORM/aws-baseline/environments/$ENVIRONMENT"
        "$TRACK1_TERRAFORM/azure-baseline/environments/$ENVIRONMENT"
    )
    
    for tf_dir in "${tf_dirs[@]}"; do
        if [[ -d "$tf_dir" && -f "$tf_dir/main.tf" ]]; then
            log_info "Checking $tf_dir"
            cd "$tf_dir"
            
            if terraform init -backend=false >/dev/null 2>&1; then
                if terraform plan -detailed-exitcode -out=tfplan.out >/dev/null 2>&1; then
                    log_success "No drift in $(basename "$tf_dir")"
                else
                    local exit_code=$?
                    if [[ $exit_code -eq 2 ]]; then
                        log_warn "Drift detected in $(basename "$tf_dir")"
                        drift_found=true
                        
                        if [[ "$VERBOSE" == "true" ]]; then
                            terraform show -json tfplan.out | jq -r '
                                .resource_changes[] | 
                                select(.change.actions[] | contains("update") or contains("replace")) | 
                                "\(.address): \(.change.actions | join(", "))"
                            '
                        fi
                    fi
                fi
                rm -f tfplan.out
            else
                log_error "Terraform init failed for $tf_dir"
            fi
        fi
    done
    
    if [[ "$drift_found" == "false" ]]; then
        log_success "Track 1 (Terraform): No drift detected"
        return 0
    else
        return 1
    fi
}

track1_ansible_drift() {
    log_info "Checking Track 1 (Ansible) drift"
    
    if [[ ! -d "$TRACK1_ANSIBLE" ]]; then
        log_warn "Ansible directory not found: $TRACK1_ANSIBLE"
        return 0
    fi
    
    cd "$TRACK1_ANSIBLE"
    
    # Check if inventory exists
    if [[ ! -d "inventory/$ENVIRONMENT" ]]; then
        log_warn "Inventory for environment '$ENVIRONMENT' not found"
        return 0
    fi
    
    # Run ansible in check mode
    if ansible-playbook -i "inventory/$ENVIRONMENT" playbooks/linux-hardening.yml --check --diff >/dev/null 2>&1; then
        log_success "Track 1 (Ansible): No drift detected (check mode passed)"
        return 0
    else
        log_warn "Track 1 (Ansible): Drift detected or check mode failed"
        if [[ "$VERBOSE" == "true" ]]; then
            ansible-playbook -i "inventory/$ENVIRONMENT" playbooks/linux-hardening.yml --check --diff 2>&1 | head -50
        fi
        return 1
    fi
}

track2_flux_drift() {
    log_info "Checking Track 2 (Flux) drift"
    
    # Check if flux is installed and cluster accessible
    if ! flux check --pre >/dev/null 2>&1; then
        log_warn "Flux not installed or cluster not accessible"
        return 0
    fi
    
    # Get all kustomizations status
    local failed_kustomizations=()
    while IFS= read -r line; do
        if [[ -n "$line" ]]; then
            failed_kustomizations+=("$line")
        fi
    done < <(flux get kustomizations -n flux-system -o json 2>/dev/null | jq -r '.[] | select(.status.conditions[]?.status == "False") | .metadata.name')
    
    if [[ ${#failed_kustomizations[@]} -eq 0 ]]; then
        log_success "Track 2 (Flux): All kustomizations reconciled"
        return 0
    else
        log_warn "Track 2 (Flux): ${#failed_kustomizations[@]} kustomization(s) failed"
        for ks in "${failed_kustomizations[@]}"; do
            log_warn "  - $ks"
            if [[ "$VERBOSE" == "true" ]]; then
                flux get kustomization "$ks" -n flux-system -o yaml 2>/dev/null | grep -A5 "conditions:"
            fi
        done
        return 1
    fi
}

track2_k3s_drift() {
    log_info "Checking Track 2 (K3s) node drift"
    
    # Check node readiness
    local not_ready_nodes=()
    while IFS= read -r line; do
        if [[ -n "$line" ]]; then
            not_ready_nodes+=("$line")
        fi
    done < <(kubectl get nodes -o json 2>/dev/null | jq -r '.items[] | select(.status.conditions[] | select(.type=="Ready" and .status!="True")) | .metadata.name')
    
    if [[ ${#not_ready_nodes[@]} -eq 0 ]]; then
        log_success "Track 2 (K3s): All nodes ready"
    else
        log_warn "Track 2 (K3s): ${#not_ready_nodes[@]} node(s) not ready"
        for node in "${not_ready_nodes[@]}"; do
            log_warn "  - $node"
        done
    fi
    
    # Check for pods in non-running state
    local failed_pods=()
    while IFS= read -r line; do
        if [[ -n "$line" ]]; then
            failed_pods+=("$line")
        fi
    done < <(kubectl get pods -A -o json 2>/dev/null | jq -r '.items[] | select(.status.phase != "Running" and .status.phase != "Succeeded") | "\(.metadata.namespace)/\(.metadata.name) (\(.status.phase))"')
    
    if [[ ${#failed_pods[@]} -eq 0 ]]; then
        log_success "Track 2 (K3s): All pods running"
        return 0
    else
        log_warn "Track 2 (K3s): ${#failed_pods[@]} pod(s) not running"
        for pod in "${failed_pods[@]:0:10}"; do
            log_warn "  - $pod"
        done
        if [[ ${#failed_pods[@]} -gt 10 ]]; then
            log_warn "  ... and $((${#failed_pods[@]} - 10)) more"
        fi
        return 1
    fi
}

cross_track_compare() {
    log_info "Cross-track comparison: Security Groups vs NetworkPolicies"
    
    if [[ -f "$SCRIPT_DIR/compare-sg-vs-netpol.py" ]]; then
        python3 "$SCRIPT_DIR/compare-sg-vs-netpol.py" --env "$ENVIRONMENT" --tf-dir "$TRACK1_TERRAFORM" --kubeconfig "${KUBECONFIG:-~/.kube/config}"
    else
        log_warn "Cross-track comparison script not found: $SCRIPT_DIR/compare-sg-vs-netpol.py"
    fi
}

generate_report() {
    local track1_tf_status=$1
    local track1_ansible_status=$2
    local track2_flux_status=$3
    local track2_k3s_status=$4
    
    local report_file="${PROJECT_ROOT}/drift-report-$(date +%Y%m%d-%H%M%S).json"
    
    cat > "$report_file" <<EOF
{
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "environment": "$ENVIRONMENT",
  "track1_terraform": {
    "drift_detected": $([ $track1_tf_status -eq 0 ] && echo false || echo true),
    "status": $([ $track1_tf_status -eq 0 ] && echo '"clean"' || echo '"drift"')
  },
  "track1_ansible": {
    "drift_detected": $([ $track1_ansible_status -eq 0 ] && echo false || echo true),
    "status": $([ $track1_ansible_status -eq 0 ] && echo '"clean"' || echo '"drift"')
  },
  "track2_flux": {
    "drift_detected": $([ $track2_flux_status -eq 0 ] && echo false || echo true),
    "status": $([ $track2_flux_status -eq 0 ] && echo '"clean"' || echo '"drift"')
  },
  "track2_k3s": {
    "drift_detected": $([ $track2_k3s_status -eq 0 ] && echo false || echo true),
    "status": $([ $track2_k3s_status -eq 0 ] && echo '"clean"' || echo '"drift"')
  },
  "overall_status": $([ $track1_tf_status -eq 0 ] && [ $track1_ansible_status -eq 0 ] && [ $track2_flux_status -eq 0 ] && [ $track2_k3s_status -eq 0 ] && echo '"clean"' || echo '"drift_detected"')
}
EOF
    
    log_info "Drift report saved to: $report_file"
    cat "$report_file"
}

main() {
    echo "=========================================="
    echo "  Dual Track IaC Drift Detection"
    echo "  Defense-in-Depth-Priority"
    echo "=========================================="
    echo ""
    
    check_prereqs || exit 1
    
    local track1_tf_status=0
    local track1_ansible_status=0
    local track2_flux_status=0
    local track2_k3s_status=0
    
    # Track 1 checks
    track1_terraform_drift || track1_tf_status=$?
    echo ""
    track1_ansible_drift || track1_ansible_status=$?
    echo ""
    
    # Track 2 checks
    track2_flux_drift || track2_flux_status=$?
    echo ""
    track2_k3s_drift || track2_k3s_status=$?
    echo ""
    
    # Cross-track comparison
    cross_track_compare
    echo ""
    
    # Generate report
    generate_report $track1_tf_status $track1_ansible_status $track2_flux_status $track2_k3s_status
    echo ""
    
    # Summary
    echo "=========================================="
    echo "  DRIFT DETECTION SUMMARY"
    echo "=========================================="
    
    local overall_clean=true
    
    if [[ $track1_tf_status -eq 0 ]]; then
        log_success "Track 1 Terraform: CLEAN"
    else
        log_error "Track 1 Terraform: DRIFT DETECTED"
        overall_clean=false
    fi
    
    if [[ $track1_ansible_status -eq 0 ]]; then
        log_success "Track 1 Ansible: CLEAN"
    else
        log_error "Track 1 Ansible: DRIFT DETECTED"
        overall_clean=false
    fi
    
    if [[ $track2_flux_status -eq 0 ]]; then
        log_success "Track 2 Flux: CLEAN"
    else
        log_error "Track 2 Flux: DRIFT DETECTED"
        overall_clean=false
    fi
    
    if [[ $track2_k3s_status -eq 0 ]]; then
        log_success "Track 2 K3s: CLEAN"
    else
        log_error "Track 2 K3s: DRIFT DETECTED"
        overall_clean=false
    fi
    
    echo ""
    if [[ "$overall_clean" == "true" ]]; then
        log_success "OVERALL: No drift detected across both tracks"
        exit 0
    else
        log_error "OVERALL: Drift detected in one or more tracks"
        exit 1
    fi
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --env|--environment)
            ENVIRONMENT="$2"
            shift 2
            ;;
        --verbose|-v)
            VERBOSE="true"
            shift
            ;;
        --help|-h)
            echo "Usage: $0 [--env ENVIRONMENT] [--verbose]"
            echo ""
            echo "Environments: dev, staging, prod (default: prod)"
            echo ""
            echo "Checks drift across:"
            echo "  Track 1: Terraform (AWS/Azure) + Ansible"
            echo "  Track 2: Flux GitOps + K3s cluster"
            echo "  Cross-track: Security Groups vs NetworkPolicies"
            exit 0
            ;;
        *)
            if [[ "$1" =~ ^(dev|staging|prod)$ ]]; then
                ENVIRONMENT="$1"
            fi
            shift
            ;;
    esac
done

main
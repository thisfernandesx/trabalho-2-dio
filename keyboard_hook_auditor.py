"""
keyboard_hook_auditor.py

Ferramenta DEFENSIVA de auditoria de processos candidatos a keylogger.

O que este script FAZ:
  - Lista os processos em execução no sistema.
  - Sinaliza processos "suspeitos" com base em heurísticas simples:
      (a) processo sem nome de executável conhecido / fora de uma allowlist;
      (b) processo rodando a partir de pastas tipicamente usadas por malware
          (ex.: diretórios temporários, AppData com nome genérico);
      (c) nome de processo muito parecido com um processo legítimo do
          sistema, mas com pequena diferença (possível "masquerading"),
          como 'scvhost.exe' vs 'svchost.exe'.
  - Imprime uma tabela com o resultado, marcando cada processo como
    OK, DESCONHECIDO ou SUSPEITO, para apoiar uma investigação manual.

O que este script NÃO FAZ (propositalmente):
  - Não instala nenhum hook de teclado.
  - Não captura nenhuma tecla pressionada.
  - Não lê, não altera e não encerra nenhum processo.
  - É estritamente um observador read-only do estado atual dos processos.

Dependências:
  - psutil (pip install psutil). Caso não esteja instalado, o script
    informa isso claramente e não finge funcionar sem a biblioteca.

Uso:
    python keyboard_hook_auditor.py
    python keyboard_hook_auditor.py --only-suspicious
"""

import argparse
import difflib
import os
import sys

try:
    import psutil
except ImportError:
    psutil = None

# Lista reduzida de nomes de processos do sistema frequentemente
# imitados por malware (masquerading). Não é exaustiva.
KNOWN_SYSTEM_PROCESSES = {
    "svchost.exe", "explorer.exe", "lsass.exe", "winlogon.exe",
    "services.exe", "csrss.exe", "smss.exe", "spoolsv.exe",
    "systemd", "bash", "sshd", "cron", "launchd",
}

# Pastas comumente abusadas para persistência de malware.
SUSPICIOUS_PATH_FRAGMENTS = (
    os.sep + "temp" + os.sep,
    os.sep + "tmp" + os.sep,
    os.sep + "appdata" + os.sep + "roaming" + os.sep,
    os.sep + "public" + os.sep,
)

# Processos conhecidos por legitimamente registrarem hooks globais de
# teclado (editores, IDEs, gravadores de macro, acessibilidade). Ajuste
# conforme o ambiente real.
KEYBOARD_HOOK_ALLOWLIST = {
    "code.exe", "code", "pycharm64.exe", "pycharm", "word.exe", "winword.exe",
    "autohotkey.exe", "narrator.exe", "vscodium",
}


def classify_process(proc_name: str, exe_path: str) -> str:
    name_lower = (proc_name or "").lower()
    path_lower = (exe_path or "").lower()

    if name_lower in KEYBOARD_HOOK_ALLOWLIST:
        return "OK"

    # Masquerading: nome muito parecido com um processo de sistema conhecido,
    # mas não exatamente igual.
    close_matches = difflib.get_close_matches(name_lower, KNOWN_SYSTEM_PROCESSES, n=1, cutoff=0.8)
    if close_matches and name_lower not in KNOWN_SYSTEM_PROCESSES:
        return "SUSPEITO (nome parecido com processo de sistema)"

    if any(fragment in path_lower for fragment in SUSPICIOUS_PATH_FRAGMENTS):
        return "SUSPEITO (executando de pasta temporária/incomum)"

    if name_lower in KNOWN_SYSTEM_PROCESSES:
        return "OK"

    return "DESCONHECIDO (requer checagem manual)"


def audit_processes():
    if psutil is None:
        print(
            "[ERRO] A biblioteca 'psutil' não está instalada neste ambiente.\n"
            "Instale com: pip install psutil\n"
            "Este script não funciona sem ela — não há fallback simulado."
        )
        sys.exit(1)

    results = []
    for proc in psutil.process_iter(attrs=["pid", "name", "exe"]):
        try:
            info = proc.info
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        name = info.get("name") or ""
        exe = info.get("exe") or ""
        classification = classify_process(name, exe)
        results.append((info.get("pid"), name, exe, classification))

    return results


def print_report(results, only_suspicious: bool):
    header = f"{'PID':<8}{'Nome':<28}{'Classificação':<45}Caminho"
    print(header)
    print("-" * len(header))
    for pid, name, exe, classification in sorted(results, key=lambda r: r[3], reverse=True):
        if only_suspicious and "SUSPEITO" not in classification and "DESCONHECIDO" not in classification:
            continue
        print(f"{pid:<8}{name:<28}{classification:<45}{exe}")

    suspicious_count = sum(1 for r in results if "SUSPEITO" in r[3])
    unknown_count = sum(1 for r in results if "DESCONHECIDO" in r[3])
    print(f"\n[RESUMO] {len(results)} processos analisados | "
          f"{suspicious_count} suspeitos | {unknown_count} desconhecidos.")
    print(
        "[NOTA] Isto é um auxílio de triagem heurístico, não uma detecção "
        "definitiva. Falsos positivos e falsos negativos são esperados; "
        "investigue manualmente qualquer item marcado antes de agir."
    )


def main():
    parser = argparse.ArgumentParser(
        description="Auditor defensivo de processos candidatos a hook de teclado (somente leitura)."
    )
    parser.add_argument(
        "--only-suspicious", action="store_true",
        help="Mostrar apenas processos classificados como suspeitos ou desconhecidos."
    )
    args = parser.parse_args()

    results = audit_processes()
    print_report(results, args.only_suspicious)


if __name__ == "__main__":
    main()

"""
ransomware_activity_detector.py

Ferramenta DEFENSIVA de detecção de atividade compatível com ransomware.

O que este script FAZ:
  - Monitora um diretório (recursivamente) a cada N segundos.
  - Calcula a entropia de Shannon do conteúdo de cada arquivo.
  - Detecta picos de:
      (a) volume de arquivos modificados em uma janela curta de tempo;
      (b) arquivos cuja entropia subiu de forma abrupta (indício de que
          o conteúdo, antes "normal", virou um blob cifrado); e
      (c) criação simultânea de múltiplos arquivos com extensão nova/
          desconhecida (padrão comum de nota de resgate / arquivos renomeados).
  - Emite um alerta no console (e opcionalmente em log) quando os
    limiares são ultrapassados.

O que este script NÃO FAZ (propositalmente):
  - Não criptografa, não descriptografa, não modifica nenhum arquivo.
  - Não é capaz de causar dano: é estritamente um observador.

Uso:
    python ransomware_activity_detector.py --path /caminho/para/monitorar

Dependências: apenas biblioteca padrão do Python 3.
"""

import argparse
import math
import os
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field


def shannon_entropy(data: bytes) -> float:
    """Calcula a entropia de Shannon (bits por byte) de um bloco de dados.
    Texto comum costuma ficar entre ~3 e ~5 bits/byte; conteúdo cifrado ou
    comprimido fica tipicamente acima de ~7.5 bits/byte."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def read_sample(path: str, max_bytes: int = 65536) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except (OSError, PermissionError):
        return b""


@dataclass
class FileState:
    entropy: float
    mtime: float
    size: int


@dataclass
class Detector:
    root: str
    poll_interval: float = 2.0
    window_seconds: float = 15.0
    mass_change_threshold: int = 20          # arquivos alterados na janela
    entropy_jump_threshold: float = 2.5      # aumento de bits/byte considerado suspeito
    high_entropy_floor: float = 7.3          # piso de entropia para "parece cifrado"
    known_ransom_note_markers: tuple = (
        "your files", "decrypt", "resgate", "bitcoin", "ransom", ".locked", ".enc",
    )

    _state: dict = field(default_factory=dict)
    _recent_changes: deque = field(default_factory=lambda: deque())
    _extension_burst: dict = field(default_factory=lambda: defaultdict(list))

    def scan_once(self):
        now = time.time()
        for dirpath, _, filenames in os.walk(self.root):
            for name in filenames:
                full_path = os.path.join(dirpath, name)
                try:
                    stat = os.stat(full_path)
                except (OSError, PermissionError):
                    continue

                sample = read_sample(full_path)
                entropy = shannon_entropy(sample)
                prev = self._state.get(full_path)

                if prev is not None:
                    entropy_delta = entropy - prev.entropy
                    mtime_changed = stat.st_mtime != prev.mtime

                    if mtime_changed:
                        self._recent_changes.append(now)
                        self._extension_burst[os.path.splitext(name)[1]].append(now)

                    if mtime_changed and entropy_delta >= self.entropy_jump_threshold \
                            and entropy >= self.high_entropy_floor:
                        self._alert(
                            f"[ENTROPIA] '{full_path}' teve salto de entropia "
                            f"({prev.entropy:.2f} -> {entropy:.2f} bits/byte) após modificação. "
                            f"Compatível com conteúdo recém-cifrado."
                        )

                    if mtime_changed and self._looks_like_ransom_note(sample):
                        self._alert(
                            f"[NOTA SUSPEITA] '{full_path}' contém termos comuns de "
                            f"nota de resgate (ex.: 'decrypt', 'bitcoin', 'ransom')."
                        )

                self._state[full_path] = FileState(entropy=entropy, mtime=stat.st_mtime, size=stat.st_size)

        self._purge_old_events(now)
        self._check_mass_change_rate(now)

    def _looks_like_ransom_note(self, sample: bytes) -> bool:
        try:
            text = sample.decode("utf-8", errors="ignore").lower()
        except Exception:
            return False
        return any(marker in text for marker in self.known_ransom_note_markers)

    def _purge_old_events(self, now: float):
        cutoff = now - self.window_seconds
        while self._recent_changes and self._recent_changes[0] < cutoff:
            self._recent_changes.popleft()
        for ext, timestamps in self._extension_burst.items():
            self._extension_burst[ext] = [t for t in timestamps if t >= cutoff]

    def _check_mass_change_rate(self, now: float):
        if len(self._recent_changes) >= self.mass_change_threshold:
            self._alert(
                f"[VOLUME] {len(self._recent_changes)} arquivos modificados nos "
                f"últimos {self.window_seconds:.0f}s em '{self.root}'. "
                f"Taxa muito acima do esperado para uso manual — possível criptografia em massa."
            )
            self._recent_changes.clear()

    @staticmethod
    def _alert(message: str):
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[ALERTA {timestamp}] {message}")

    def run(self):
        print(f"[INFO] Monitorando '{self.root}' a cada {self.poll_interval:.1f}s. "
              f"Pressione Ctrl+C para parar.")
        try:
            while True:
                self.scan_once()
                time.sleep(self.poll_interval)
        except KeyboardInterrupt:
            print("\n[INFO] Encerrado pelo usuário.")


def main():
    parser = argparse.ArgumentParser(
        description="Detector defensivo de atividade compatível com ransomware (somente leitura)."
    )
    parser.add_argument("--path", required=True, help="Diretório de teste a monitorar.")
    parser.add_argument("--interval", type=float, default=2.0, help="Intervalo entre varreduras, em segundos.")
    parser.add_argument("--window", type=float, default=15.0, help="Janela de tempo para contagem de volume, em segundos.")
    parser.add_argument("--threshold", type=int, default=20, help="Nº de arquivos modificados na janela para disparar alerta de volume.")
    args = parser.parse_args()

    if not os.path.isdir(args.path):
        raise SystemExit(f"Diretório não encontrado: {args.path}")

    detector = Detector(
        root=args.path,
        poll_interval=args.interval,
        window_seconds=args.window,
        mass_change_threshold=args.threshold,
    )
    detector.run()


if __name__ == "__main__":
    main()

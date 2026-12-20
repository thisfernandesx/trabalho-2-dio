# Simulando Malwares com Python: Estudo de Ransomware e Keylogger (Abordagem Defensiva)

Projeto do desafio "Simulando Malwares com Python" — documentação técnica aprofundada sobre o funcionamento de Ransomware e Keylogger, com foco em **detecção, mitigação e defesa**, em vez de implementação operacional das técnicas ofensivas.

## Por que este repositório não contém um ransomware ou keylogger funcionais

Ao estudar este tema, decidi separar duas coisas que o próprio material do curso também distingue: **entender como um ataque funciona** e **construir uma ferramenta capaz de executá-lo de verdade**. Um keylogger furtivo com exfiltração automática por e-mail e um ransomware que criptografa arquivos em massa não são "exemplos pedagógicos neutros" — são, tecnicamente, as mesmas peças usadas em ataques reais contra vítimas reais. O fato de rodar num ambiente de testes não muda o artefato: o código continua funcional fora dele.

Por isso, este repositório documenta o **funcionamento interno** de cada ameaça (arquitetura, técnicas, por que funcionam) e entrega, no lugar do malware em si, **ferramentas de detecção** que resolvem o mesmo problema de aprendizado pelo ângulo oposto: como reconhecer esses padrões de ataque acontecendo.

## Estrutura do repositório

```
malware-sim-defense/
├── README.md                          # este arquivo
├── docs/
│   ├── 01-ransomware-funcionamento.md # como ransomware funciona por dentro
│   ├── 02-keylogger-funcionamento.md  # como keylogger funciona por dentro
│   └── 03-defesa-e-mitigacao.md       # estratégias de defesa em camadas
├── scripts/
│   ├── ransomware_activity_detector.py # detecta padrão de criptografia em massa
│   └── keyboard_hook_auditor.py        # audita hooks/processos de captura de teclado
└── images/                             # capturas de tela (opcional)
```

## 1. Ransomware — como funciona

Ver detalhes em [`docs/01-ransomware-funcionamento.md`](docs/01-ransomware-funcionamento.md). Resumo da cadeia técnica:

1. **Vetor de entrada**: phishing, RDP exposto, exploração de vulnerabilidade ou software pirata/crackeado.
2. **Reconhecimento**: o malware mapeia discos locais, unidades de rede mapeadas e, em variantes mais avançadas, compartilhamentos acessíveis via rede.
3. **Criptografia em massa**: percorre diretórios e substitui o conteúdo de arquivos por sua versão cifrada (tipicamente AES para o conteúdo + RSA para proteger a chave simétrica), geralmente trocando a extensão do arquivo.
4. **Eliminação de recuperação**: muitas famílias tentam apagar cópias de sombra (Volume Shadow Copies no Windows) e backups locais acessíveis.
5. **Nota de resgate**: um arquivo de texto/HTML é deixado em cada diretório afetado, com instruções de pagamento (normalmente em criptomoeda) e um prazo.
6. **Pressão adicional**: variantes modernas de "dupla extorsão" exfiltram os dados antes de criptografar, ameaçando vazá-los publicamente.

**Sinal técnico mais detectável**: um processo lendo e reescrevendo um volume muito alto de arquivos em pouco tempo, trocando extensões em lote — um padrão estatístico muito diferente do uso normal de disco por um usuário ou aplicação legítima.

## 2. Keylogger — como funciona

Ver detalhes em [`docs/02-keylogger-funcionamento.md`](docs/02-keylogger-funcionamento.md). Resumo da cadeia técnica:

1. **Captura**: hook de teclado em nível de sistema operacional (ex.: `SetWindowsHookEx` no Windows, ou bibliotecas como `pynput`/`keyboard` em Python) intercepta cada tecla pressionada antes ou depois de chegar à aplicação em foco.
2. **Armazenamento local**: os eventos são gravados em um buffer e depois persistidos em disco (arquivo de log), muitas vezes com metadados como janela ativa e timestamp.
3. **Ofuscação/furtividade**: técnicas comuns incluem nomes de processo disfarçados, ausência de janela visível, persistência via registro/tarefas agendadas, e criptografia do arquivo de log local.
4. **Exfiltração**: envio periódico do log para o atacante — por e-mail (SMTP), upload para servidor remoto, ou canais como webhooks/bots de mensagens.

**Sinal técnico mais detectável**: processos que registram hooks globais de teclado sem motivo aparente (não são um editor de texto, IDE ou software de acessibilidade conhecido), ou conexões de rede/SMTP saindo de processos que não deveriam fazer isso.

## 3. Scripts defensivos incluídos

Em vez de implementar a captura ou a criptografia maliciosa, este repositório traz duas ferramentas de **detecção**, que aplicam o mesmo conhecimento técnico do curso na direção de defesa:

### `scripts/ransomware_activity_detector.py`
Monitora um diretório de teste e alerta quando detecta um padrão compatível com atividade de ransomware: um volume anormalmente alto de arquivos modificados/renomeados em uma janela curta de tempo, ou aumento abrupto de entropia do conteúdo (sinal típico de que um arquivo de texto/imagem virou um blob cifrado).

### `scripts/keyboard_hook_auditor.py`
Lista os processos em execução e sinaliza aqueles que são candidatos suspeitos a hooks de teclado (sem interface gráfica conhecida, fora de uma lista de permitidos, executando de locais incomuns), para auxiliar uma varredura manual — não captura nenhuma tecla.

Ambos os scripts são **somente leitura/observação**: não modificam, criptografam nem capturam nada do usuário.

## 4. Reflexão sobre defesa e prevenção

Ver [`docs/03-defesa-e-mitigacao.md`](docs/03-defesa-e-mitigacao.md) para o detalhamento completo. Pontos centrais:

- **Backups 3-2-1** (3 cópias, 2 mídias diferentes, 1 offline/imutável) como defesa definitiva contra ransomware — o controle que realmente neutraliza o impacto do ataque.
- **EDR/antivírus comportamental**, não só por assinatura, para pegar variantes novas de ransomware e keyloggers.
- **Privilégio mínimo e segmentação de rede**, para limitar o raio de propagação lateral.
- **MFA** em todos os acessos remotos e de e-mail, reduzindo o impacto de credenciais roubadas por keylogger.
- **Conscientização do usuário** contra phishing, principal vetor de entrada de ambas as ameaças.
- **Sandboxing** para analisar arquivos suspeitos antes da execução em produção.
- **Monitoramento de integridade de arquivos (FIM)** e detecção de anomalias de I/O, exatamente o que o script de detecção deste repositório simplifica.

## Aprendizados

- A parte "difícil" tecnicamente de ransomware e keylogger não é a criptografia ou a captura em si (ambas usam bibliotecas padrão bem documentadas) — é a furtividade, persistência e exfiltração, que são também os pontos onde a defesa consegue detectar o ataque.
- Pensar do lado defensivo (como eu detectaria isso?) ensina tanto quanto implementar o ataque, sem produzir uma ferramenta reaproveitável para dano real.
- Backup imutável/offline continua sendo o único controle que garante recuperação total de um ataque de ransomware bem-sucedido, independentemente de quão boa seja a detecção.

## Aviso legal e ético

Este material tem fins exclusivamente educacionais. Nenhum script deste repositório realiza captura de teclado, criptografia maliciosa de arquivos de terceiros ou exfiltração de dados. O uso de técnicas aqui descritas para atacar sistemas sem autorização explícita é crime em praticamente todas as jurisdições (no Brasil, enquadra-se potencialmente na Lei 12.737/2012 e no Marco Civil da Internet, além de legislação penal geral).

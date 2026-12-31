**English** | [简体中文](09-behavior-detection-and-safety-score.zh-CN.md) | [Architecture Index](README.md)

# Chapter 9: Behavior detection, safety score, and analysis reports

Chapters 5 and 6 explain how Sandvisor records what a program does inside a sandbox. A recording alone does not answer the question that most users have, which is whether the program is safe. An ordinary installer can produce thousands of events in a few minutes, and reading them takes training. This chapter explains how the host service turns those events into findings, a safety score, and a written report.

## 1. Judging a program by its behavior

Traditional antivirus software begins with the file. It computes a fingerprint of the program and looks for that fingerprint in a list of known malware. The method works well for malware that someone has already analyzed. It cannot recognize a new program, and an attacker can give an old program a new fingerprint by changing a few bytes.

Behavior detection begins with actions. Malware can change its appearance cheaply, but it still has to do its job. Ransomware must rewrite the user's documents. A password stealer must open the files in which browsers keep passwords. A backdoor must arrange to start again after a reboot. Each of these actions passes through the operating system, where it can be observed. A sandbox suits this method well, because the program runs for real while the user's own files stay out of reach.

Two difficulties remain. The first is that ordinary software performs many of the same actions. A backup tool also reads and writes many documents, and an updater also starts again after a reboot. The second is that a single event rarely proves anything. Sandvisor therefore divides the judgment into three questions. Detection rules establish what happened. Identity checks establish which program did it and who published that program. The safety score weighs all findings together.

This work takes place in the host service, outside the virtual machine. As [Chapter 5](05-zero-trust-telemetry-and-forensics.md) explains, the guest is no longer trusted once user software starts. The guest is the Windows system inside the virtual machine. It supplies records and never supplies conclusions. Every record keeps a label that states whether the guest reported it or the host observed it directly. Later stages give more weight to what the host saw for itself.

![Figure 1 Behavior detection, safety score, and analysis reports](../assets/fig11-behavior-detection-pipeline.svg)

Figure 1 shows the path from recorded events to the results that the user reads:

1. The guest agent sends records from inside the virtual machine. They contain kernel events and, when the user has enabled it, traces of the Windows functions that programs call.
2. The host adds its own observations. It audits network traffic at the edge of the virtual machine, examines captured memory, and compares the disk after the sandbox stops.
3. The host converts all records into one common form and orders them by time. It then assigns each process to the process tree it belongs to and notes where records are missing.
4. Detection rules compare the prepared records with descriptions of known behavior. Each match becomes a finding that carries its evidence and the related MITRE ATT&CK[^mitreattack] technique.
5. Identity checks establish who published the program behind a finding and which programs led to it. The result decides how much weight an ambiguous finding deserves.
6. The safety score combines the weighted findings into one number between 0 and 100 and a verdict.
7. AI models are optional. When the user connects one, it can contribute an estimate to the score or write the text of the report.
8. The Behavior Inspector presents the conclusions first and keeps the raw records behind them one step away.

## 2. Preparing the evidence

The sources in Figure 1 describe the same session in different terms. A kernel event names a process and a file. An API trace names a Windows function and its arguments. A network audit names an address and a port. Before any rule runs, the host converts each record into a common form. This form consists of an action, the process that performed it, and a set of named properties. A rule can then refer to a program writing a file without knowing which source reported it.

The host also restores the order of events. Records travel over separate channels and can arrive slightly out of sequence, yet many attacks are recognizable only by the order of their steps. The host therefore sorts process starts and operations by time before it evaluates them.

Each process is then assigned to a process tree. A process tree is a program together with every program that it started, directly or through others. The tree is a natural unit of responsibility. A malicious installer often hands its work to a helper program, and the actions of the helper should count against the installer. Separation between trees matters just as much. A user may run a browser and an unknown tool in the same sandbox. The activity of the browser should then not add to the suspicion about the tool.

Records can be lost when a program produces events faster than they can be delivered. A missing record might be one step of an attack, so the host keeps track of such gaps. It marks the analysis as partially covered and does not read the silence as proof that nothing happened.

## 3. Detection rules

A detection rule describes one behavior that deserves attention. It states the condition to look for, how serious the behavior is, an explanation in plain language, and the related entry in MITRE ATT&CK. ATT&CK is a public catalog of attacker behavior. The goal of an attacker is called a tactic, such as remaining on a machine. One way of reaching that goal is called a technique, such as adding a startup entry. Because the catalog is shared across the industry, an analyst can look up any finding in published literature.

Rules differ in how much context they need. Table 1 lists the four kinds of conditions.

Table 1: Kinds of rule conditions

| Condition | What it recognizes | Example |
| :--- | :--- | :--- |
| Single event | One action that is notable by itself | A command deletes the shadow copies[^shadowcopy] that Windows keeps for file recovery |
| Repetition | The same kind of action many times within a limited period | A program overwrites a long series of existing documents within seconds |
| Ordered sequence | Several actions in a particular order | A program reads the password store of a browser, decrypts it, and then sends data to the network |
| Related processes | Actions of separate processes that belong together | One script starts a command that creates an account and another that makes the account an administrator |

Conditions with several steps usually provide stronger evidence. A single event often has an innocent explanation. Each additional step rules out more of the ordinary programs that might have caused it.

Related rules are grouped into rule packs, listed in Table 2.

Table 2: Built-in rule packs

| Rule pack | What it covers |
| :--- | :--- |
| Software Profiles | Normal work of installers, updaters, browsers, developer tools, utilities, and office programs |
| Windows Security Baseline | Suspicious use of built-in Windows tools, startup entries, services, scheduled tasks, and system settings |
| Threat Behaviors | Typical signs of malware, such as mass file encryption, access to stored passwords, and cryptocurrency mining |
| Deep API Tracing | Actions that only the opt-in API tracing of [Chapter 6](06-deep-api-tracing-engine.md) can see, such as placing code inside another process |
| Multi-Step Attack Chains | Sequences that connect several stages of one attack |
| Host Integrity Checks | Facts that the host verified itself, such as network traffic that the guest failed to report |

The first pack differs from the others because it does not look for threats. It recognizes that a program behaves like an installer or a browser, and this knowledge helps to interpret the other findings.

An administrator can turn packs off or import additional ones. Imported rules come from outside Sandvisor, so their influence is limited. Their findings always count as guest-reported evidence, and they cannot impose the lasting limits on the score that Section 6 describes. The service checks an imported pack when it arrives and again each time it is loaded.

## 4. Examining files without running them

Watching behavior alone can miss things. Code may wait for a certain date, a remote command, or a condition that never occurs in the sandbox. Static analysis helps here by reading the contents of a file without running it.

A program file reveals a good deal about itself. It lists the Windows functions that it intends to call, and this list hints at its abilities. A program that requests the functions for reading the keyboard may be able to record keystrokes. The entropy[^entropy] of the file shows whether large parts of it are compressed or encrypted, which is common when a program hides its real code. Scripts, shortcuts, installer packages, and office documents with macros can be examined in a similar way.

The host performs this analysis at three moments. These are the delivery of files to the sandbox, the capture of code from memory, and the disk inspection after the sandbox stops. An attacker can build a file that is meant to confuse or exhaust the program that reads it. The analyzer therefore limits how much of a file it reads, how far it unpacks the contents, and how long it spends.

An ability is different from an action. Many legitimate programs can read the keyboard, so the contents of a file on disk do not produce a finding by themselves. They strengthen a finding when the program is later seen doing what its file suggested. Code captured from memory is treated differently. It is there only because of some behavior, such as one program writing instructions into another. The analysis of captured code can therefore produce a finding directly.

## 5. Establishing who acted

The same action can be routine or alarming, depending on the program behind it. An updater from a known publisher that installs a service is doing its normal work. An unknown program from the Downloads folder that installs a service deserves a closer look.

A file name cannot settle the question, because any file can carry any name. A digital signature can. The publisher signs the program with a secret key, and a certificate authority vouches for the publisher. On Windows this format is called Authenticode[^authenticode]. A valid signature establishes who published the file and that nobody has changed it since. The guest agent supplies the fingerprint and the signature data of the file. The host performs the verification itself, using the certificate authorities that the host computer trusts, and does not rely on any verdict from the guest.

A signature describes a file. It says nothing about what happens to the running program afterwards. Attackers load their own libraries into signed programs, inject code into them, or simply use signed Windows tools for their own purposes. Sandvisor therefore lets a signature influence only findings that are ambiguous. Figure 2 shows the decision.

```mermaid
flowchart TD
    A["1. A rule matches"] --> B{"2. Does a reviewed exception apply?"}
    B -- "Yes" --> C["3. Shown with an explanation, not scored"]
    B -- "No" --> D{"4. Would this be an attack from any program?"}
    D -- "Yes" --> F["6. Finding with full weight"]
    D -- "No" --> E{"5. Is the program verified and uncompromised?"}
    E -- "No" --> F
    E -- "Yes" --> G["7. Finding with reduced weight"]
```

Figure 2 follows a rule match through the identity check:

1. A rule matches one or more recorded actions of a program.
2. A few well-known programs regularly do things that a rule must report for anyone else. Firefox, for example, prepares its own child processes in a way that resembles code injection. A short, reviewed list of exceptions names the publisher and the exact behavior. An exception applies only to a program that passes the checks described in step 5.
3. A match covered by an exception appears with its explanation and does not affect the score.
4. Some behavior is an attack no matter who performs it. Encrypting the user's documents or injecting code into a foreign process belongs to this group, and no signature reduces its weight.
5. For ambiguous behavior, the host checks the signature and the history of the process. The history includes every program that led to this one. A trusted program that was started by an untrusted one may only be carrying out its orders. Trust also ends when the program loads an unsigned foreign library or does something serious. After another program has injected code into it, the exceptions from step 2 no longer apply. If the injected code took control, the programs that it starts are not trusted either.
6. Findings that fail the identity check keep their full weight. The Windows tools that attackers use most often also belong here, even though Microsoft signed them.
7. Findings that pass the identity check remain visible and count for less.

Verifying a signature takes a moment. When the identity of the program is the only open question about a match, the host holds the match for a few seconds. If no answer arrives in that time, the match becomes an ordinary finding. A delay can postpone a warning but cannot suppress it.

## 6. The safety score

The findings of a session vary in number and importance. The safety score summarizes them in a form that can be read at a glance and compared between sessions. It starts at 100 and falls as evidence accumulates. Table 3 shows how the score translates into a verdict. Until the first score is available, the verdict reads Pending.

Table 3: Score ranges and verdicts

| Safety score | Verdict | Meaning |
| :--- | :--- | :--- |
| 75 to 100 | Safe | The session showed no significant evidence of harmful behavior |
| 40 to 74 | Suspicious | Some behavior needs an explanation before the program is trusted |
| 0 to 39 | Malicious | The session contains strong evidence of an attack |

Adding up all findings would give a misleading result. A large installer can trigger the same minor rule hundreds of times, while a real attack may consist of four events. The calculation follows six principles that address this problem.

1. Weight follows the quality of the evidence. A finding counts for more when the behavior is severe, when the rule is specific, and when the host observed the behavior itself.
2. Repetition adds little. Each further occurrence of the same finding contributes less than the one before.
3. Every process tree has its own account. The session receives the score of its worst tree, so minor observations about unrelated programs do not add up to an accusation.
4. Variety matters. An attack usually proceeds in stages, such as gaining a foothold, hiding, collecting data, and sending it out. Findings from several stages within one tree reinforce each other, because ordinary software seldom covers so many of them.
5. Weak evidence has a limit. When only general rules have matched, the built-in calculation stops within the Suspicious range.
6. Strong evidence leaves a lasting mark. A completed attack chain sets a ceiling that the score cannot exceed for the rest of the session. Neither harmless activity nor idle time removes it.

The Inspector draws the score as a line over time. Each change is stored together with the findings that caused it, so a reader can select a drop and see its reasons.

A separate chart, the behavior profile, answers a different question. The score states how dangerous a session looks, and the profile states what kind of program it resembles. One half compares the session with six kinds of everyday software: installer, updater, browser, developer tool, utility, and office program. The other half compares it with six kinds of malware: stealer, ransomware, backdoor, miner, worm, and loader. Both halves can respond at once. An installer that secretly brings along malware looks like an installer and a loader at the same time.

## 7. Optional AI models

Everything described so far runs on the host with fixed rules and formulas. It needs no internet connection and sends nothing away. This is the default. A user who wants a second opinion can connect an AI model, either from a cloud provider or running on the same computer. Table 4 describes the two roles that a model can take.

Table 4: Roles of optional AI models

| Role | When it works | What it contributes | What stays outside its control |
| :--- | :--- | :--- | :--- |
| Live decision model | While the sandbox runs, after significant changes and at intervals | An estimate of the risk, blended into the score and the behavior profile | The findings, the ceilings set by strong evidence, and the stored records |
| Analysis model | After the sandbox stops, or when the user requests a report | The text of the report | The score, the verdict, and the list of findings |

The limits in the last column exist because a language model[^llm] reads text, and part of that text originates from the program under examination. A program could give a file a name that reads like an instruction to declare the session safe. This technique is called prompt injection[^promptinjection], and Sandvisor assumes that someone will try it. Text from the guest is placed in a marked section, and characters that could imitate the markers are replaced. The model must answer in a fixed format. The ceilings from Section 6 also apply to the opinion of the model. A deceived model can therefore move the score only within the range that the rules leave open. In reports, the host inserts the score and the verdict itself and removes references to findings that do not exist.

Privacy needs equal care. Before any data leaves the computer, the host removes user names, the computer name, account identifiers, e-mail addresses, credentials, and private network addresses. In the default balanced mode, the model still receives process names, commands, and network destinations from inside the sandbox, with personal information removed. They make its assessment more accurate. In strict mode, a decision model receives only information that the host itself wrote, such as rule names and counters. An analysis model no longer sees paths, commands, or destinations. Files and memory contents are never sent in either mode. The [Privacy Policy](../../PRIVACY.md) lists the details.

The host service stores access keys for these models in encrypted form and shows only a masked version in the interface. Connections to public providers must be encrypted. Connecting to another computer on the private network requires the approval of an administrator. The service has high privileges, and nobody should be able to use it to explore that network. When a model is slow or unavailable, the built-in calculation continues without it. Recording and detection never wait for a model.

## 8. Reports and the Behavior Inspector

When a monitored sandbox stops, the service writes a final report. It contains a summary, the key findings, recommended actions, and a note on whether the recorded data was complete. Without an analysis model, the service composes the text from the findings by using fixed templates. While the sandbox is still running, the user can request an interim report. If a later inspection of the stopped disk finds new facts, the Inspector suggests generating the report again.

The Behavior Inspector is arranged from conclusions to evidence. The first five tabs present results: Detections, Live Analysis, Report, Graph, and Artifacts. The remaining five hold the recorded events: Process Tree, Files, Registry, Network, and API. Every finding links to the process and the records on which it rests, so each conclusion can be checked.

Exporting a session is a separate function. An export contains the recorded tables for use in other tools and leaves out the score and the report.

## 9. What a verdict means

A verdict describes one session and the behavior that was visible in it. Safe means that this session showed no significant evidence of harm. It does not certify the file. A program may recognize the virtual machine and stay quiet, wait for a date, or require an action that the user never took. Coverage also depends on settings. The rules for deep API tracing, for example, have nothing to examine while that feature is off.

Errors in the other direction are possible as well. Administration and security tools do unusual things for good reasons and can receive a Suspicious verdict. For this reason every verdict comes with its findings, and every finding comes with its evidence and an explanation. The final decision about the program belongs to the reader.

Previous: [Chapter 8: Security boundaries, automatic updates, activity records, and diagnostics](08-security-updates-and-diagnostics.md) | Index: [Architecture Index](README.md)

## Terminology notes

[^mitreattack]: MITRE ATT&CK is a public knowledge base of attacker goals (tactics) and methods (techniques). Security products use its identifiers so that their findings can be compared and looked up.

[^shadowcopy]: A shadow copy is a snapshot of a disk that Windows keeps so that earlier versions of files can be restored. Ransomware often deletes shadow copies to prevent recovery.

[^entropy]: Entropy measures how random data looks. Plain text and ordinary program code have moderate entropy, while compressed or encrypted data has entropy close to the maximum.

[^authenticode]: Authenticode is Microsoft's digital code-signing format. It identifies the publisher of a Windows program and shows whether the file changed after signing.

[^llm]: A language model is an AI system trained on large amounts of text. It reads a text prompt and produces a text answer or an estimate.

[^promptinjection]: Prompt injection is an attack on language models. Untrusted data contains text that looks like instructions, and the attacker hopes that the model will follow it.

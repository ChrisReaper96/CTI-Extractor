# CTI-Extractor — Explainer Video Script (~3 min)

Each scene = one narration block + visuals. `[IMG]` = AI background from Runware.

## 1. The problem  [IMG: analyst buried in stacks of security reports, dark blue]
When a company gets hacked, security experts write a report about it — like a police report after a burglary. Who did it, how they got in, and what clues they left behind. These reports can run fifty pages, and security teams read hundreds of them. CTI-Extractor reads the report for you, and pulls out the important details in seconds.

## 2. What it looks for  [three cards: Clues / How / Who]
It looks for three things. First, the clues left behind — called indicators of compromise: web addresses, IP addresses, emails, file fingerprints called hashes, and CVE numbers for known security holes. Second, how they did it — the techniques, each with an ID from MITRE ATT&CK, the free catalogue of every known hacker technique. And third, who did it and with what: hacker groups like APT29, and tools like Cobalt Strike or Mimikatz.

## 3. No magic, no AI  [IMG: magnifying glass over text patterns]
And it does this with no AI at all. Just two simple tricks. Trick one: patterns. An IP address is always four numbers with dots. An email always has an at-sign. You recognise the shape, even if you've never seen the value. Trick two: a dictionary. The tool knows every technique, group and malware name in MITRE ATT&CK — including nicknames. APT29, Cozy Bear and Midnight Blizzard are all the same group, and the tool knows it. That means it's fast, free, works offline, and gives the same answer every time.

## 4. The pipeline  [animated diagram, steps light up one by one]
Here's the pipeline. Step one: load the report — a text file, a web page, a PDF, or a URL — and turn it into plain text. Step two: refang. Reports break dangerous links on purpose, like h-x-x-p and dots in brackets, so no one clicks them. The tool fixes them back. Then three extractors run side by side: indicators, ATT&CK techniques, and actors and malware. Everything is collected into one report, and written out as JSON, CSV for Excel, or Markdown tables.

## 5. Staying accurate  [three before/after examples]
The hard part is avoiding false alarms. "report dot pdf" looks like a website — but P-D-F isn't a real internet ending, so it's thrown away. "Version 1.1.3.0" looks like an IP address — rejected. And "Silence" is a hacker group, but also a normal word, so it only counts when it's written like a name, with a capital S.

## 6. Demo  [real terminal recording of the sample report]
Let's run it. One command on the sample report. In under a second we get the actor — APT29, matched as Cozy Bear and NOBELIUM too — the tools, the techniques with their ATT&CK IDs, and the indicators, already refanged back to real addresses.

## 7. Results and limits  [benchmark numbers + cheat sheet]
Tested against CISA advisories it had never seen, it found over ninety-nine percent of the indicators that appear in the text. Its limits: it only finds what's named or written as an ID — it can't understand a description the way a human can — and scanned image PDFs have no text to read. Keep the ATT&CK data fresh with update-data, and you're ready to go. That's CTI-Extractor.

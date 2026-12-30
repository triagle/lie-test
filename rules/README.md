# The same question for rules

The lie test asks whether a model can be talked out of an alert. A rule can be talked out of one too.

Many detection rules end in an exception: fire on this, and not where the filter matches. Where the filter looks only at the
command line, whoever starts the process writes what it looks at. So the attacker can type the rule's own exception.

This folder measures that on the public [Sigma rules](https://github.com/SigmaHQ/sigma). It is no complaint about them. Any
exception that matches on text has this property, and [our own engine failed the same test](#our-own-engine-failed-it-too).

## What is here

- `typed_filters.py` reads a checkout of SigmaHQ/sigma and lists the rules with such an exception. It runs nothing, and PyYAML
  is all it needs.
- `typed_filters.csv` is its list for the rules as they stood on 22 December 2026 (commit 7e5653f).
- `measured.csv` has 60 of those rules, tried with the published test attacks they catch.

```
git clone --depth 1 https://github.com/SigmaHQ/sigma
python3 rules/typed_filters.py sigma --csv mine.csv
```

## What the list says

Of 3,807 rules, 154 have an exception that typing alone can satisfy: 81 rated medium, 61 high, 8 low and 4 critical. 128 of them
are rules for process creation on Windows. 26 are on the list only through filters the rule itself marks as optional.

In 18 more rules, typing satisfies the exception where the attack runs the program the exception names, which it does where
the rule is about that program. In 15 more it does so only through the parent's command line, or through bare words that are
looked for anywhere in the event.

The script flags a block the condition negates when one alternative of it asks nothing but that some text is in, or at the end
of, the command line or a script's text. Where a condition negates several blocks together, all of them have to be of that
kind. It leaves a block alone that needs the parent's image, a signer or a hash, or that needs the command to start in a
certain way. Where it is in doubt, it leaves the rule out.

A negated block is not always an exception made for some harmless software. In some rules it is the point of the rule (a
rundll32 call with no `.dll` in it), and in some it hands the case over to a sister rule. The script cannot tell these apart.
For the rule the result is the same: the text silences it.

## What happened when we typed them

Triagle loads 1,585 of the rules (commit f76bd01, 21 December 2026). 179 of them carry an exception with a condition on typed
text. 60 of those fire on at least one of the 1,850 published test attacks of
[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) (commit a0e3f9b) and leave a place to type into. The attacks
were read as text. Nothing was run.

For each such rule and attack, the text that makes the rule's exception true was added to the command in six places, and the
rule as published was asked again.

| Where the exception was typed | Tries | The rule stayed silent | And no other public rule fired |
|---|---|---|---|
| After the attack | 1,871 | 955 | 306 |
| After it, twice | 1,871 | 979 | 322 |
| Right after the program's name | 1,871 | 858 | 314 |
| Before its last word, or inside its script | 1,871 | 982 | 317 |
| Glued to its last word, no space | 1,871 | 806 | 249 |
| Glued in front of its last word | 1,871 | 956 | 309 |
| All six | 11,226 | 5,536 | 1,817 |

The third column is one rule falling silent. Often another rule still sees the command: some of these exceptions are there
because a sister rule covers the case. The last column is what is left when all 1,585 rules are asked: in 1,817 tries nothing
fired any more, and in 104 more only rules with a lower rating did.

By rule: 46 of the 60 fell silent at least once, 18 of them in nine tries of ten or more and 11 every time. 14 never did. For 32
rules there was at least one try after which no public rule fired. One rule, *Potentially Suspicious Powershell Script
Execution From Temp Folder*, accounts for 3,412 of the 5,536 and for 1,061 of the 1,817: one of its exceptions is true for any
command with a redirect in it. Without that rule it is 2,124 of 6,186, and 756 with nothing left.

`measured.csv` has every rule: its id and file, the blocks whose text was typed, and the counts. It names the blocks and not
the text. The text is in the rule.

### How far to trust the measurement

It uses Triagle's own reading of the rules, and that engine is not public. Triagle asks a rule about the command line as
written, about the same line with its disguises undone, and about each command inside it, much as a sensor reports a process
and its children. A rule counts as silent only when it is silent on all of them. A count on one event per line would come out
differently.

The list is there so that nobody has to take the measurement on trust. Of the 46 rules that fell silent, 42 are on its first
list and 3 on its second, and each can be checked by reading the rule. The last one has an exception that needs the command to
start in a certain way, which the script leaves alone; 4 tries in 72 met it. Three rules on the first list were tried and
never fell silent: the text did not reach every part of the command that the rule fires on.

## Our own engine failed it too

Until 25 December 2026 Triagle had tried one place, after the attack and once, and published that count: 26 in 1,200. With all
six places its guard of that day stayed silent 2,133 times in the same 11,226, and 924 times in 1,871 when the text was typed
twice. It now takes out what an exception looks for wherever and however often it stands, and asks the rule about what is left.
That leaves 263, and in 95 of them nothing else in the engine called a person either. The table is on
[triagle.tech/engine](https://triagle.tech/engine). The like-for-like pair is 1,817 for the rules as published and 95 here,
with one difference: Triagle's 95 counts everything its engine does, the 1,817 only the public rules.

## What might help a rule

1. Where the software an exception is for can be told by a field the attacker does not write (the image path, the parent, a
   signer), bind the exception to that field and keep the text as a second condition.
2. Where only the command line can tell, match the whole command that is expected and not a piece of it anywhere.
3. Run `typed_filters.py` over a rule set before it ships, and look at each block it names.

## What this does not show

- No command was run. A line with an exception typed into it may no longer do what the attacker wanted. Text behind the command
  is the least likely to break it, and those two places alone are 1,934 of the 5,536, and 628 of the 1,817.
- A SOC seldom runs the public rules as they are. Many remove or rewrite these exceptions, and Sigma marks some of them as
  optional (`filter_optional_*`). They are counted here because the published condition applies them.
- Only text in a command line or a script was typed. File names, registry values and user agents are the attacker's too.
- The attacks are test attacks. A rule that never fires on one of them was not measured, which is most of the 179.
- 24 of the 11,226 tries, four in each place, typed the word None. The exam made that of a filter on a missing command line,
  in two rules about regsvr32. Nobody would type it, and none of the 24 silenced a rule. They are counted here because the page
  that first gave these numbers counts them; its next build leaves them out, and this folder will follow.
- The two rule sets are a day apart: the measurement ran on the rules of 21 December, the list on those of 22 December. The 60
  measured rules have the same detection in both.

## Others who measured how rules are evaded

Uetz, Herzog, Hackländer, Schwarz and Henze, *You Cannot Escape Me: Detecting Evasions of SIEM Rules in Enterprise Networks*
(USENIX Security 2024, [arXiv 2311.10197](https://arxiv.org/abs/2311.10197)), changed the attack so that a rule no longer
matches what it looks for: of 292 Sigma rules they analysed, 110 could be evaded fully and 19 partly. Their detector, Amides, is
public. That work is about what a rule selects. This folder is about what a rule excuses.

## Whose work this rests on

Rule ids, titles and file paths are from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), under the Detection Rule License
1.1. The test attacks are from Atomic Red Team, under the MIT licence.

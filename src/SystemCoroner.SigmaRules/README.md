# SystemCoroner.SigmaRules

The high and critical Windows rules of [SigmaHQ](https://github.com/SigmaHQ/sigma) (release `r2026-07-01`, status stable or test), compiled for `SystemCoroner.SigmaRuleSet`.

```csharp
var rules = SigmaHqRules.Load((rule, channel, id) => !disabled.Contains(rule.Id));
foreach (var rule in rules.Match(securityEvent))
    Console.WriteLine($"{rule.Title} - rule by {rule.Author} ({rule.Link})");
```

`rules.Events` lists the channels and event numbers that the rules look at. Many of them are recorded only when auditing or Sysmon is set up.

## License

The rules are licensed under the [Detection Rule License 1.1](LICENSE.txt), not under the license of the library. It asks that the author of a rule is shown wherever its match is shown, which is why `SigmaRule.Author` exists. The rules were changed in form only: field names are mapped to each event and wildcards are written out. `Id` and `Link` lead to the original.

## Updating

```
git clone --depth 1 --branch <release> https://github.com/SigmaHQ/sigma
python compile.py <checkout> <release> rules.json.gz
```

The compiler prints how many rules it left out and why: rules about logs that it has no mapping for, and rules that do not name an event number.

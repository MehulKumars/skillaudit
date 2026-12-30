# Contributing

The most useful things you can send are a harmless skill that gets a bad verdict, and an attack that gets a good one.

- **False alarm:** fill in [this form](https://github.com/MehulKumars/skillaudit/issues/new?template=false-alarm.yml). It asks for the rule id and the
  line it is about.
- **Missed attack, or a hole in the scanner:** report it privately, as described in the [security policy](SECURITY.md).

## Set up

You need Python 3.9 or newer and nothing else.

```bash
git clone https://github.com/MehulKumars/skillaudit
cd skillaudit
python -m skillaudit path/to/skill
```

## Test

```bash
bash scripts/check.sh                     # what GitHub runs for a pull request. Everything in the next line, and the build
python -m unittest discover -s tests      # rules, built-in checks, hostile files, reports, lockfile, action, docs
python tests/perf_redos.py 20             # every rule against text built to slow it down
```

`git config core.hooksPath .githooks` makes the first one run before every push. The same tests run on a Mac every night
when something changed.

## Change a rule

1. Rules are in [`skillaudit/rules.py`](skillaudit/rules.py). Give every rule examples in
   [`tests/rule_examples.py`](tests/rule_examples.py): text it must catch, and harmless text that looks like it. A rule
   without examples fails the tests.
2. Use quantifiers with an upper limit, such as `[^\n]{0,80}`. The speed test finds patterns that can be made to hang.
3. If it is about an attack, use addresses that lead nowhere: `203.0.113.0/24` and `*.example.invalid`. Never commit live
   malware.
4. Known gaps and false alarms are listed in the same file. If your change fixes one, its test turns red: remove the entry.

## Change the documentation

The tests check that every link between the pages works and that the drawings match their source.

```bash
python tools/make_diagrams.py             # the drawings in docs/images
python tools/make_screenshots.py          # the pictures of reports
python build_pyz.py                       # dist/skillaudit.pyz
```

`docs/COURSE.md` is written from the texts of the course in [`web/src/course`](web/src/course). Change them there, then run
`node web/tools/course-markdown.ts`.

## Change the browser version

It is in [`web/`](web/README.md) and needs Node.js 22.12 or newer.

```bash
cd web
npm ci
npm run dev        # the site, with live reload
npm test           # types, unit tests, and the comparison with the command line
npm run test:e2e   # the built site in Chrome
```

It runs the released scanner in `web/vendor/skillaudit`, not the source beside it. So a change to a rule reaches the site with
the next release.

The rules and test files contain attack patterns on purpose. An antivirus program may complain about them.

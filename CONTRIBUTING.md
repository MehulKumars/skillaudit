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
git config core.hooksPath .githooks       # once: from now on the check runs before every push
pip install -r scripts/lint.txt           # once, if you like: finds small mistakes before GitHub does
bash scripts/check.sh                     # the check. It tests what your change can break, "check.sh all" tests everything
python scripts/test.py cli lock           # only tests/test_cli.py and tests/test_lock.py. Without a name: all, on every core
python tests/perf_redos.py 20             # every rule against text built to slow it down
```

A change to words takes seconds, one to the scanner one or two minutes.

## What happens to a pull request

1. GitHub runs the same check, with the oldest and the newest Python on Linux and the oldest on Windows. A change to the
   documentation skips the tests of the scanner. A newer commit stops the older run.
2. `check` has to be green. Nothing else blocks a merge.
3. After the merge, and before every release, the tests run with all supported versions. A Mac tries the day's changes at night.

Keep a pull request to one subject. It is easier to review, and easier to take back.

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

It is in [`web/`](web/README.md) and needs Node.js 22.13 or newer.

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

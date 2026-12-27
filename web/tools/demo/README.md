# How the film is made

Everything in it is real. It opens on the site's front page. The two files are a demo skill from the scanner's tests, with their real line numbers. The
terminal shows lines of what the command printed. The report is the `report.html` that this scan wrote, running inside the
film. The numbers are the measured ones that the page shows. Only the big sentences and the movement were made for the film.
The terminal shows only findings whose title fits in one line, the front page and the report end where their window ends, and
both use the film's fonts.

| File | What it does |
|---|---|
| `prepare.py` | Scans the demo skill with the scanner, and keeps the files, the terminal output and the report |
| `page.mjs` | Photographs the site's front page |
| `scenes.js`, `film.html` | The film as a web page, 34 seconds long. Every frame is a function of the time, so it can be drawn again exactly |
| `frames.py` | Draws the frames in a browser without a window, and joins them with the score |
| `music.py` | The score. It has a beat every half second, like the scenes, and is played by recordings of real instruments |

**Three rules keep it clear.** There is one sentence at a time, always in the same place, and below it the one thing the
sentence is about. The product is on screen from the first second until the numbers at the end. Every window stands whole inside the frame, and long
lines go on in the next row, so nothing looks cut off. And everything is large enough
to read on a phone: the sentences are a tenth of the frame's height, and code is 44 pixels.

**There are no sound effects,** only one light tune. Small notes mark the four steps of the attack.

## Make it again

It needs ffmpeg, Python with `playwright`, `numpy`, `scipy`, `soundfile` and Pillow, and the fonts Inter, TeX Gyre Pagella
and Cascadia Mono. None of them is needed to build or test the site.

```bash
npm run build && npm run preview &                    # the page, on http://localhost:4173/
node tools/demo/page.mjs
python tools/demo/prepare.py                          # scans with the scanner of this repository
python tools/demo/frames.py stills 1 6.8 13 17.2 24.8 # a sheet of frames, to check before the long part
python tools/demo/frames.py render                    # one file per scene; name a scene to draw only that one
python tools/demo/music.py
python tools/demo/frames.py join                      # build/demo/out/skillaudit-demo.mp4
```

The recordings go into `build/demo/samples`: [VSCO 2 Community Edition](https://github.com/sgossner/VSCO-2-CE) as `vsco`,
and the npm packages `@audio-samples/piano-velocity5` and `-velocity8` unpacked as `p5` and `p8`.

## Credits

- Piano: [Salamander Grand Piano V3](https://archive.org/details/SalamanderGrandPianoV3) by Alexander Holm,
  [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). Notes were transposed, filtered and mixed.
- Plucked strings, harp, marimba and drum: VSCO 2 Community Edition by Versilian Studios, CC0.
- The music itself was written for this film.

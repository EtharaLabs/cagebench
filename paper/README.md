# Building the Technical Report

The source for the Phase 1A `cagebench` technical report lives in `main.tex` with verified references in `references.bib`, pre-generated `main.bbl` (for standalone `pdflatex` and arXiv AutoTeX builds), and the compiled PDF `main.pdf`. Temporary LaTeX build artifacts (`.aux`, `.blg`, `.log`, `.out`, `.fls`, `.fdb_latexmk`) are gitignored.

```sh
cd paper
latexmk -pdf main.tex
```

Or with `pdflatex` and `bibtex`:

```sh
cd paper
pdflatex main.tex
bibtex main
pdflatex main.tex
pdflatex main.tex
```

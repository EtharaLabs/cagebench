# Building the Technical Report

The source for the Phase 1A `cagebench` technical report lives in `main.tex` with verified references in `references.bib`. Compiled PDFs and LaTeX build artifacts are gitignored.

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

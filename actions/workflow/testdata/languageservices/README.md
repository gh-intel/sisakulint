# actions/languageservices の test data（手を加えずに写したもの）

actions/languageservices（https://github.com/actions/languageservices 、MIT License）の test data を、手を加えずに写した。取得は 2026-11-16、release-v0.3.62 への更新は 2026-12-19。

- 版: `8e5973b4c9a14ebd526a44799823ac168dbcd291`（release-v0.3.62）
- 元の path: `workflow-parser/testdata/reader/*.yml`（195 file）（この directory の下に、元の repository の root からの path のまま置いた）
- license: MIT License。元の license の file を `LICENSE` に写して置いた
- 写した file の git の blob の SHA が、上の版の元の file の blob の SHA と同じことを確かめた（2026-12-19、`gh api repos/actions/languageservices/git/trees/<版>?recursive=1` の `workflow-parser/testdata/reader/` の下の `sha` と `git hash-object` を比べた）
- この directory の file の数: 196（この `README.md` を除き、license の file を含む）
- この directory の file の一覧全体の sha256（この directory で `find . -type f -not -path ./README.md -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum`）: `d75a480c5565fffd2d9088e1ed46a8e250156529a786266adb79848217a530ca`
- 読むテスト: `TestLanguageservicesReader`（`reader_test.go`）。file の数と sha256 は `TestThirdPartyCopies` が固定する
- release-v0.3.61（`b71ac284fc6a7382c22ecbf3e0009a6ae216823b`）から release-v0.3.62 で変わったのは `events-mapping-all.yml` の 1 file（`issues` の activity type `status_changed`）だけである（`gh api repos/actions/languageservices/compare/release-v0.3.61...release-v0.3.62 --jq '.files[].filename'`）

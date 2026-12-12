# Proposed cdxgen #5012 pull request

Validation base: `1ae9ffa57d38ea45fb4f5b3165b5593c4c01aec7`; unchanged [four-file patch](https://github.com/cdxgen/cdxgen/compare/master...victrvondoom:fix/cdxgen-5012-go-stdlib-license).

## What and why

Go SBOMs included the standard-library component but omitted its license. Set `BSD-3-Clause` on the shared standard-library component, consistent with Go's [distribution license](https://github.com/golang/go/blob/master/LICENSE). This covers both module-source and compiled-binary scans without changing the component's version, identity, or dependency edges.

## Linked issue

Closes #5012.

## Credits

Reported-by: hmmh-d-s <241760425+hmmh-d-s@users.noreply.github.com>  
Link: https://github.com/cdxgen/cdxgen/issues/5012

## How was this tested?

- Two regression suites failed without the fix; all three focused Go inventory, dependency, and native-BOM suites passed with it on current `master`.
- Packed the CLI and checked CycloneDX output for a Go module and a locally compiled executable in a synthetic root filesystem. Both went from no stdlib license to `BSD-3-Clause`; both BOMs validated, and component identity and dependency edges were unchanged.
- Biome and `git diff --check` passed.

![Before: no license for the standard library in source or binary scans. After: both report BSD-3-Clause.](https://raw.githubusercontent.com/victrvondoom/cdxgen/c3398fe3420b21686c8ab7b00daffc2de683fa19/demo-media/cdxgen-5012-go-stdlib-license.png)

## AI use

- [ ] None
- [ ] Assist
- [ ] Pair
- [ ] Copilot
- [x] Auto

- [ ] The tests pass, and I can explain and maintain this change.

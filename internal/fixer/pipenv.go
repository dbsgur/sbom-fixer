package fixer

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"sbomapp/internal/sbom"
)

// pipenvEnv keeps pipenv non-interactive (no prompts, no spinner) and
// pinned to this project: the Pipfile is given explicitly (a PIPENV_PIPFILE
// in the user's environment must not redirect it), an activated virtualenv
// is ignored, and pipenv must not start installing a Python through pyenv
// or asdf (PIPENV_YES would otherwise accept that prompt).
func pipenvEnv(pipfilePath string) []string {
	return []string{
		"PIPENV_YES=1", "PIPENV_NOSPIN=1",
		"PIPENV_PIPFILE=" + pipfilePath,
		"PIPENV_IGNORE_VIRTUALENVS=1",
		"PIPENV_DONT_USE_PYENV=1", "PIPENV_DONT_USE_ASDF=1",
	}
}

// pipenvUpgrade re-resolves one package in Pipfile.lock only. pipenv picks
// the newest version allowed by the Pipfile and the other locked packages
// (with --lock-only a "name==X" argument does not pin X), leaves the Pipfile
// untouched and keeps every unrelated pin, unlike `pipenv lock`, which
// re-resolves the whole lock.
//
// categories are the lock categories to update. Without them pipenv
// 2023.x only updates "default" and would add a dev-only package there.
func pipenvUpgrade(name string, categories []string) []string {
	args := []string{"upgrade", name, "--lock-only"}
	if len(categories) > 0 {
		args = append(args, "--categories", strings.Join(categories, ","))
	}
	return args
}

// pipenvCategories are the lock categories to update for r: those that pin
// it now plus, for a direct dependency, those of its Pipfile declarations.
// "default" comes first: pipenv resolves the categories in the given order
// and constrains the others by default's result.
func pipenvCategories(lock []byte, decls []sbom.PyRequirement, r Request) ([]string, error) {
	cats, _ := sbom.PipfileLockCategories(lock, r.Name)
	if r.Direct {
		want := sbom.NormalizePyPIName(r.Name)
		for _, d := range decls {
			if c := sbom.PipenvLockCategory(d.Section); d.Name == want && !slices.Contains(cats, c) {
				cats = append(cats, c)
			}
		}
	}
	slices.SortStableFunc(cats, func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == "default":
			return -1
		case b == "default":
			return 1
		}
		return strings.Compare(a, b)
	})
	for _, c := range cats {
		// pipenv splits --categories on commas and spaces
		if c == "" || strings.ContainsAny(c, ", ") {
			return nil, fmt.Errorf("pipenv 카테고리 이름 %q이(가) 비어 있거나 쉼표·공백을 포함해 자동 수정하지 않습니다", c)
		}
	}
	return cats, nil
}

// pipenvFailure explains a failed pipenv run from its output.
func pipenvFailure(out string, direct bool) string {
	msg := "pipenv 실행 실패 (명령 로그 참고)"
	switch {
	case strings.Contains(out, "명령을 찾을 수 없습니다"):
		return msg + " — pipenv가 설치되어 있지 않거나 PATH에 없습니다"
	case strings.Contains(out, "No such command") || strings.Contains(out, "No such option") ||
		strings.Contains(out, "invalid choice") || strings.Contains(out, "unrecognized arguments"):
		return msg + " — pipenv upgrade --lock-only --categories를 지원하는 pipenv(2023.7 이상)가 필요합니다"
	case !direct:
		return msg + " — " + parentConstraintNote
	}
	return msg
}

// fixPipenv upgrades packages of a pipenv project.
//
//   - Direct: the constraint in the Pipfile is rewritten in place (form,
//     extras and markers kept), then `pipenv upgrade <name> --lock-only`.
//   - Transitive: pipenv has no override mechanism, so only
//     `pipenv upgrade <name> --lock-only`, i.e. within the parents' ranges.
//     The Pipfile is not touched; a vulnerable version that stays locked is
//     reported instead of being forced by a new top-level declaration.
//
// Direct dependencies go first so that their new versions can unlock
// transitive upgrades.
func fixPipenv(ws *Workspace, g []Request) []Result {
	lockPath := ws.Abs(g[0].Manifest)
	dir := filepath.Dir(lockPath)
	pipfilePath := filepath.Join(dir, "Pipfile")
	ws.Progress("pipenv 패키지 수정 중: " + ws.Rel(dir))

	bk := ws.TakeBackup(pipfilePath, lockPath)
	if bk[pipfilePath] == nil {
		return failAll(g, "Pipfile을 찾을 수 없습니다")
	}
	decls, err := sbom.ParsePipfile(bk[pipfilePath])
	if err != nil {
		return failAll(g, "Pipfile 파싱 실패: "+err.Error())
	}
	text := string(bk[pipfilePath])

	results := make([]Result, len(g))
	parentHeld := make([]bool, len(g)) // runtime copy is only reachable through parents
	var ran []int
	for _, i := range directFirst(g) {
		r := g[i]
		results[i].Request = r
		prevLock, _ := os.ReadFile(lockPath)
		cats, err := pipenvCategories(prevLock, decls, r)
		if err != nil {
			results[i].Message = err.Error()
			continue
		}
		parentHeld[i] = r.Direct && slices.Contains(cats, "default") && !declaredIn(decls, r.Name, "packages")
		args := pipenvUpgrade(r.Name, cats)
		cmd := "pipenv " + strings.Join(args, " ")
		how := "간접 의존성: " + cmd
		edited := text
		switch decl := findPyDecl(decls, r.Name); {
		case r.Direct && decl.found:
			newText, changes, err := pipfileUpgrade(text, decls, r.Name, r.TargetVersion)
			if err != nil {
				results[i].Message = err.Error()
				continue
			}
			if err := os.WriteFile(pipfilePath, []byte(newText), 0o644); err != nil {
				results[i].Message = "Pipfile 저장 실패: " + err.Error()
				continue
			}
			edited = newText
			how = fmt.Sprintf("Pipfile %s 선언을 %s(으)로 변경 (%s)", r.Name, strings.Join(changes, ", "), cmd)
		case r.Direct:
			how = cmd // marked direct but not in the Pipfile: upgrade within ranges
		}
		if out, err := ws.Run(dir, pipenvEnv(pipfilePath), "pipenv", args...); err != nil {
			results[i].Message = pipenvFailure(out, r.Direct && !parentHeld[i])
			// Undo this package only; earlier successful steps stay.
			_ = os.WriteFile(pipfilePath, []byte(text), 0o644)
			if prevLock != nil {
				_ = os.WriteFile(lockPath, prevLock, 0o644)
			}
			continue
		}
		text = edited
		results[i].Message = how
		ran = append(ran, i)
	}
	if len(ran) == 0 {
		bk.Restore()
		return results
	}
	verifyPyLock(sbom.PipfileLockParser{}, lockPath, g, ran, results, parentConstraintNote)
	for _, i := range ran {
		// Declared only outside [packages] but also pulled into default by
		// other packages: those parents can hold the runtime copy back.
		if parentHeld[i] && !results[i].Success && !strings.Contains(results[i].Message, parentConstraintNote) {
			results[i].Message += ". " + parentConstraintNote
		}
	}
	ws.RecordChanged(bk)
	return results
}

// declaredIn reports whether the Pipfile declares name in section.
func declaredIn(decls []sbom.PyRequirement, name, section string) bool {
	want := sbom.NormalizePyPIName(name)
	for _, d := range decls {
		if d.Name == want && d.Section == section {
			return true
		}
	}
	return false
}

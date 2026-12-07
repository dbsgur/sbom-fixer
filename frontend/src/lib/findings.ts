// Pure helpers for working with findings. No React, no Wails.
import type {Component, Finding, FixRequest, Severity} from '../types'

export const componentKey = (c: Component) => `${c.ecosystem}|${c.manifest}|${c.name}@${c.version}`

export const findingKey = (f: Finding) => componentKey(f.component)

export interface FindingFilter {
  query: string
  severity: Severity | 'ALL'
  ecosystem: string
  fixableOnly: boolean
}

export const EMPTY_FILTER: FindingFilter = {query: '', severity: 'ALL', ecosystem: 'ALL', fixableOnly: false}

/** Matches package name, advisory id or any alias (CVE/GHSA), case-insensitively. */
export function matchesQuery(f: Finding, query: string): boolean {
  const q = query.trim().toLowerCase()
  if (!q) return true
  if (f.component.name.toLowerCase().includes(q)) return true
  return f.vulns.some(v => v.id.toLowerCase().includes(q) || (v.aliases ?? []).some(a => a.toLowerCase().includes(q)))
}

export function filterFindings(findings: Finding[], filter: FindingFilter): Finding[] {
  return findings.filter(f =>
    (filter.severity === 'ALL' || f.severity === filter.severity) &&
    (filter.ecosystem === 'ALL' || f.component.ecosystem === filter.ecosystem) &&
    (!filter.fixableOnly || f.fixable) &&
    matchesQuery(f, filter.query),
  )
}

export const ecosystemsOf = (findings: Finding[]) => Array.from(new Set(findings.map(f => f.component.ecosystem)))

export const countVulns = (findings: Finding[]) => findings.reduce((n, f) => n + f.vulns.length, 0)

export function toFixRequest(f: Finding): FixRequest {
  return {
    ecosystem: f.component.ecosystem,
    name: f.component.name,
    currentVersion: f.component.version,
    targetVersion: f.fixVersion,
    manifest: f.component.manifest,
    direct: f.component.direct,
  }
}

const JS_PACKAGE_MANAGERS: Record<string, {override: string; update: string}> = {
  'package-lock.json': {override: 'overrides', update: 'npm install --package-lock-only'},
  'yarn.lock': {override: 'resolutions', update: 'yarn install'},
  'pnpm-lock.yaml': {override: 'pnpm.overrides', update: 'pnpm install --lockfile-only'},
}

/** How the JS package manager owning a lock file is driven (npm by default). */
export function jsPackageManager(manifest: string) {
  const base = manifest.slice(manifest.lastIndexOf('/') + 1)
  return JS_PACKAGE_MANAGERS[base] ?? JS_PACKAGE_MANAGERS['package-lock.json']
}

function pythonPlan(f: Finding): string {
  const c = f.component
  const base = c.manifest.slice(c.manifest.lastIndexOf('/') + 1)
  if (base === 'poetry.lock') {
    return c.direct
      ? `pyproject.toml 선언을 ${f.fixVersion}로 변경 (제약 형식 유지) → poetry add --lock`
      : `poetry update ${c.name} --lock (상위 패키지 제약 범위 내)`
  }
  if (base === 'uv.lock') {
    return c.direct
      ? `pyproject.toml 선언을 ${f.fixVersion}로 변경 (제약 형식 유지) → uv add --no-sync`
      : `uv lock --upgrade-package ${c.name}==${f.fixVersion}`
  }
  if (base === 'Pipfile.lock') {
    return c.direct
      ? `Pipfile 선언을 ${f.fixVersion}로 변경 (제약 형식 유지) → pipenv upgrade ${c.name} --lock-only`
      : `pipenv upgrade ${c.name} --lock-only (상위 패키지 제약 범위 내)`
  }
  return `${c.manifest}의 고정 버전 교체`
}

/** Human readable description of what a fix will do. */
export function fixPlan(f: Finding): string {
  const c = f.component
  switch (c.ecosystem) {
    case 'npm': {
      const pm = jsPackageManager(c.manifest)
      return c.direct ? `package.json 의존성 버전 변경 → ${pm.update}` : `package.json ${pm.override} 추가 → ${pm.update}`
    }
    case 'Go':
      return c.name === 'stdlib'
        ? `go.mod toolchain을 go${f.fixVersion.replace(/^v/, '')}로 지정 → go mod tidy`
        : `go get ${c.name}@${f.fixVersion} → go mod tidy`
    case 'PyPI':
      return pythonPlan(f)
  }
  return ''
}

export const manifestsOf = (findings: Finding[]) => Array.from(new Set(findings.map(f => f.component.manifest)))

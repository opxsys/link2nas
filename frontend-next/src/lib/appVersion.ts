// APP_VERSION is usually the release tag, which already starts with "v".
// Only a bare version number gets the prefix; "unknown" or a branch name stays as is.
export function formatAppVersion(version: string): string {
  return /^\d/.test(version) ? `v${version}` : version
}

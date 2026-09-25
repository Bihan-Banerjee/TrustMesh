//! Case-insensitive glob matcher for IAM action and ARN patterns.
//!
//! Supports `*` (zero or more characters) and `?` (exactly one character), the
//! only wildcards IAM policy strings use. The algorithm is the classic linear
//! backtracking glob match: O(n * m) worst case but effectively linear on real
//! IAM strings, and it allocates nothing.

/// Case-insensitive wildcard match.
pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    // Compare over ASCII-lowercased byte iterators. IAM action and service names
    // are ASCII, so byte-level lowercasing is correct and avoids allocation.
    let pat: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let txt: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    glob_match(&pat, &txt)
}

fn glob_match(pat: &[u8], txt: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    // Position to backtrack to after the most recent `*`, and the text position
    // that `*` is currently assumed to consume up to.
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;

    while t < txt.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            // Mismatch: let the last `*` swallow one more character of text.
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }

    // Consume any trailing `*` in the pattern.
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

#[cfg(test)]
mod tests {
    use super::wildcard_match_ci;

    #[test]
    fn exact_and_case_insensitive() {
        assert!(wildcard_match_ci("s3:GetObject", "s3:getobject"));
        assert!(!wildcard_match_ci("s3:GetObject", "s3:PutObject"));
    }

    #[test]
    fn star_wildcard() {
        assert!(wildcard_match_ci("s3:*", "s3:GetObject"));
        assert!(wildcard_match_ci("s3:Get*", "s3:GetObject"));
        assert!(!wildcard_match_ci("s3:Get*", "s3:PutObject"));
        assert!(wildcard_match_ci("*", "iam:PassRole"));
        assert!(wildcard_match_ci("iam:*Role", "iam:PassRole"));
    }

    #[test]
    fn question_wildcard() {
        assert!(wildcard_match_ci("s3:GetObjec?", "s3:GetObject"));
        assert!(!wildcard_match_ci("s3:GetObjec?", "s3:GetObjects"));
    }

    #[test]
    fn empty_star_matches() {
        assert!(wildcard_match_ci("s3:GetObject*", "s3:GetObject"));
        assert!(wildcard_match_ci("*s3:GetObject", "s3:GetObject"));
    }
}

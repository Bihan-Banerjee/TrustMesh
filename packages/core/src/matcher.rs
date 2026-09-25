//! Glob matcher for IAM action and ARN patterns.
//!
//! Supports `*` (zero or more characters) and `?` (exactly one character), the
//! only wildcards IAM policy strings use. The algorithm is the classic linear
//! backtracking glob match: O(n * m) worst case but effectively linear on real
//! IAM strings, and it allocates only when case-folding is requested.
//!
//! Action strings are compared case-insensitively (matching IAM), while ARNs are
//! compared case-sensitively. The `case_insensitive` flag selects which.

/// Match `pattern` against `text`, optionally case-insensitively.
pub fn wildcard_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    if case_insensitive {
        let pat: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
        let txt: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
        glob_match(&pat, &txt)
    } else {
        glob_match(pattern.as_bytes(), text.as_bytes())
    }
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
    use super::wildcard_match;

    fn ci(pattern: &str, text: &str) -> bool {
        wildcard_match(pattern, text, true)
    }

    fn cs(pattern: &str, text: &str) -> bool {
        wildcard_match(pattern, text, false)
    }

    #[test]
    fn exact_and_case_insensitive() {
        assert!(ci("s3:GetObject", "s3:getobject"));
        assert!(!ci("s3:GetObject", "s3:PutObject"));
    }

    #[test]
    fn case_sensitive_for_arns() {
        assert!(cs("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key"));
        assert!(!cs("arn:aws:s3:::Bucket/*", "arn:aws:s3:::bucket/key"));
    }

    #[test]
    fn star_wildcard() {
        assert!(ci("s3:*", "s3:GetObject"));
        assert!(ci("s3:Get*", "s3:GetObject"));
        assert!(!ci("s3:Get*", "s3:PutObject"));
        assert!(ci("*", "iam:PassRole"));
        assert!(ci("iam:*Role", "iam:PassRole"));
    }

    #[test]
    fn question_wildcard() {
        assert!(ci("s3:GetObjec?", "s3:GetObject"));
        assert!(!ci("s3:GetObjec?", "s3:GetObjects"));
    }

    #[test]
    fn empty_star_matches() {
        assert!(ci("s3:GetObject*", "s3:GetObject"));
        assert!(ci("*s3:GetObject", "s3:GetObject"));
    }
}

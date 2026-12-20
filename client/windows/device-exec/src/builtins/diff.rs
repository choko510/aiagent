//! Linear-space Myers-Hirschberg line diff ported from `fastsh/src/diff.rs`
//! (commit `ed05f34362725afe932bfbaa76f1fa270ec9512e` + `disjoint_mid` fast-path from `v1.5.0` / `8e96fce`),
//! wrapped for typed `CompareFiles`.

use crate::builtins::read_text_bytes_for_encoding;
use crate::encoding::{decode_bytes_truncated, resolve_encoding_mode, EncodingMode};
use crate::native::{
    CompareFilesRequest, CompareFilesResponse, DiffLine, NativeError, NativeExecContext,
};
use std::collections::HashMap;
use std::path::Path;

const MAX_DIFF_LINES: usize = 20_000;
const MAX_DIFF_OUTPUT_LINES: usize = 4_000;

/// Edit script operation produced by [`compute_diff_ops`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffOp {
    Equal(usize),
    Delete(usize),
    Insert(usize),
}

pub fn normalize_diff_line(s: &str, ignore_case: bool, ignore_ws: bool) -> String {
    let mut out = if ignore_ws {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    } else {
        s.to_string()
    };
    if ignore_case {
        out = out.to_lowercase();
    }
    out
}

fn intern_lines<'a>(a: &'a [String], b: &'a [String]) -> (Vec<u32>, Vec<u32>, usize) {
    let mut ids: HashMap<&'a str, u32> = HashMap::with_capacity(a.len() + b.len());
    let mut next_id = 0u32;
    let mut intern = |s: &'a str| -> u32 {
        if let Some(&id) = ids.get(s) {
            id
        } else {
            let id = next_id;
            next_id += 1;
            ids.insert(s, id);
            id
        }
    };
    let ka: Vec<u32> = a.iter().map(|s| intern(s.as_str())).collect();
    let kb: Vec<u32> = b.iter().map(|s| intern(s.as_str())).collect();
    (ka, kb, next_id as usize)
}

/// Computes a minimal edit script using linear-space Myers-Hirschberg with safe fallback.
pub fn compute_diff_ops(
    ctx: &NativeExecContext<'_>,
    a: &[String],
    b: &[String],
) -> Result<Vec<DiffOp>, NativeError> {
    let (ka, kb, num_ids) = intern_lines(a, b);
    let mut ops = Vec::with_capacity(ka.len().max(kb.len()));

    let mut prefix = 0usize;
    let min_len = ka.len().min(kb.len());
    while prefix < min_len && ka[prefix] == kb[prefix] {
        ops.push(DiffOp::Equal(prefix));
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (ka.len() - prefix).min(kb.len() - prefix)
        && ka[ka.len() - 1 - suffix] == kb[kb.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_end = ka.len() - suffix;
    let b_end = kb.len() - suffix;
    let mid_a = &ka[prefix..a_end];
    let mid_b = &kb[prefix..b_end];
    // Disjoint middles have an empty LCS, so the only valid edit script is
    // delete-all + insert-all. One bitmap pass over dense interned IDs is O(N)
    // and avoids quadratic Myers-Hirschberg work on unrelated large regions
    // (backported from fastsh v1.5.0 / 8e96fce).
    let disjoint_mid = mid_a.len().saturating_mul(mid_b.len()) > 4096 && {
        let mut in_a = vec![false; num_ids];
        for &id in mid_a {
            in_a[id as usize] = true;
        }
        mid_b.iter().all(|&id| !in_a[id as usize])
    };
    if disjoint_mid {
        ctx.check_abort()?;
        for i in prefix..a_end {
            ops.push(DiffOp::Delete(i));
        }
        for j in prefix..b_end {
            ops.push(DiffOp::Insert(j));
        }
    } else if prefix < a_end || prefix < b_end {
        let max_len = (a_end - prefix) + (b_end - prefix);
        let mut vf = vec![0isize; 2 * max_len + 3];
        let mut vb = vec![0isize; 2 * max_len + 3];
        myers_hirschberg(
            ctx, &ka, prefix, a_end, &kb, prefix, b_end, &mut vf, &mut vb, &mut ops,
        )?;
    }

    for i in a_end..ka.len() {
        ops.push(DiffOp::Equal(i));
    }
    Ok(ops)
}

#[allow(clippy::too_many_arguments)]
fn myers_hirschberg(
    ctx: &NativeExecContext<'_>,
    ka: &[u32],
    mut a0: usize,
    mut a1: usize,
    kb: &[u32],
    mut b0: usize,
    mut b1: usize,
    vf: &mut [isize],
    vb: &mut [isize],
    ops: &mut Vec<DiffOp>,
) -> Result<(), NativeError> {
    loop {
        ctx.check_abort()?;
        while a0 < a1 && b0 < b1 && ka[a0] == kb[b0] {
            ops.push(DiffOp::Equal(a0));
            a0 += 1;
            b0 += 1;
        }
        let mut tail = 0usize;
        while a0 < a1 - tail && b0 < b1 - tail && ka[a1 - 1 - tail] == kb[b1 - 1 - tail] {
            tail += 1;
        }
        let orig_a1 = a1;
        a1 -= tail;
        b1 -= tail;

        let n = a1 - a0;
        let m = b1 - b0;
        if n == 0 {
            for j in b0..b1 {
                ops.push(DiffOp::Insert(j));
            }
            for i in a1..orig_a1 {
                ops.push(DiffOp::Equal(i));
            }
            return Ok(());
        }
        if m == 0 {
            for i in a0..a1 {
                ops.push(DiffOp::Delete(i));
            }
            for i in a1..orig_a1 {
                ops.push(DiffOp::Equal(i));
            }
            return Ok(());
        }

        let Some((x_start, y_start, x_end, y_end)) =
            find_middle_snake(ctx, &ka[a0..a1], &kb[b0..b1], vf, vb)?
        else {
            for i in a0..a1 {
                ops.push(DiffOp::Delete(i));
            }
            for j in b0..b1 {
                ops.push(DiffOp::Insert(j));
            }
            for i in a1..orig_a1 {
                ops.push(DiffOp::Equal(i));
            }
            return Ok(());
        };

        let left_n = x_start;
        let left_m = y_start;
        let right_n = n - x_end;
        let right_m = m - y_end;

        if left_n + left_m == 0 && right_n + right_m == 0 {
            for k in x_start..x_end {
                ops.push(DiffOp::Equal(a0 + k));
            }
            for i in a1..orig_a1 {
                ops.push(DiffOp::Equal(i));
            }
            return Ok(());
        }

        if left_n == n && left_m == m {
            for i in a0..a1 {
                ops.push(DiffOp::Delete(i));
            }
            for j in b0..b1 {
                ops.push(DiffOp::Insert(j));
            }
            for i in a1..orig_a1 {
                ops.push(DiffOp::Equal(i));
            }
            return Ok(());
        }

        if left_n + left_m > 0 {
            myers_hirschberg(ctx, ka, a0, a0 + x_start, kb, b0, b0 + y_start, vf, vb, ops)?;
        }
        for k in x_start..x_end {
            ops.push(DiffOp::Equal(a0 + k));
        }

        if right_n + right_m > 0 && tail == 0 {
            a0 += x_end;
            b0 += y_end;
            continue;
        }
        if right_n + right_m > 0 {
            myers_hirschberg(ctx, ka, a0 + x_end, a1, kb, b0 + y_end, b1, vf, vb, ops)?;
        }
        for i in a1..orig_a1 {
            ops.push(DiffOp::Equal(i));
        }
        return Ok(());
    }
}

fn find_middle_snake(
    ctx: &NativeExecContext<'_>,
    a: &[u32],
    b: &[u32],
    vf: &mut [isize],
    vb: &mut [isize],
) -> Result<Option<(usize, usize, usize, usize)>, NativeError> {
    let n = a.len() as isize;
    let m = b.len() as isize;
    let delta = n - m;
    let odd = (delta & 1) != 0;
    let max_d = (n + m + 1) / 2;
    let offset = (n + m + 1) as usize;

    vf[offset + 1] = 0;
    vb[offset + 1] = 0;

    for d in 0..=max_d {
        if (d & 63) == 0 {
            ctx.check_abort()?;
        }
        let mut k = -d;
        while k <= d {
            let idx = (offset as isize + k) as usize;
            let mut x = if k == -d || (k != d && vf[idx - 1] < vf[idx + 1]) {
                vf[idx + 1]
            } else {
                vf[idx - 1] + 1
            };
            let mut y = x - k;
            let x0 = x;
            let y0 = y;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            vf[idx] = x;

            if odd {
                let back_k = delta - k;
                if back_k >= -(d - 1) && back_k <= (d - 1) {
                    let b_idx = (offset as isize + back_k) as usize;
                    if x + vb[b_idx] >= n {
                        return Ok(Some((x0 as usize, y0 as usize, x as usize, y as usize)));
                    }
                }
            }
            k += 2;
        }

        let mut k = -d;
        while k <= d {
            let idx = (offset as isize + k) as usize;
            let mut bx = if k == -d || (k != d && vb[idx - 1] < vb[idx + 1]) {
                vb[idx + 1]
            } else {
                vb[idx - 1] + 1
            };
            let mut by = bx - k;
            let bx0 = bx;
            let by0 = by;
            while bx < n && by < m && a[(n - 1 - bx) as usize] == b[(m - 1 - by) as usize] {
                bx += 1;
                by += 1;
            }
            vb[idx] = bx;

            if !odd {
                let fwd_k = delta - k;
                if fwd_k >= -d && fwd_k <= d {
                    let f_idx = (offset as isize + fwd_k) as usize;
                    if vf[f_idx] + bx >= n {
                        let x_start = (n - bx) as usize;
                        let y_start = (m - by) as usize;
                        let x_end = (n - bx0) as usize;
                        let y_end = (m - by0) as usize;
                        return Ok(Some((x_start, y_start, x_end, y_end)));
                    }
                }
            }
            k += 2;
        }
    }
    Ok(None)
}

pub fn execute_compare_files(
    ctx: &NativeExecContext<'_>,
    req: &CompareFilesRequest,
) -> Result<CompareFilesResponse, NativeError> {
    ctx.check_abort()?;
    let left_verified = ctx.fence.resolve_existing(Path::new(&req.left_path))?;
    let right_verified = ctx.fence.resolve_existing(Path::new(&req.right_path))?;

    let enc_mode = match req.encoding.as_deref() {
        Some(label) => resolve_encoding_mode(label).map_err(NativeError::UnsupportedOption)?,
        None => EncodingMode::Auto,
    };

    let cap = ctx.config.effective_max_output_bytes();
    let (left_bytes, left_trunc) =
        read_text_bytes_for_encoding(ctx, &left_verified, cap, enc_mode)?;
    let (right_bytes, right_trunc) =
        read_text_bytes_for_encoding(ctx, &right_verified, cap, enc_mode)?;

    let left_text = decode_bytes_truncated(&left_bytes, enc_mode, None, left_trunc).text;
    let right_text = decode_bytes_truncated(&right_bytes, enc_mode, None, right_trunc).text;

    let left_raw: Vec<String> = left_text.lines().map(str::to_owned).collect();
    let right_raw: Vec<String> = right_text.lines().map(str::to_owned).collect();
    if left_raw.len() > MAX_DIFF_LINES || right_raw.len() > MAX_DIFF_LINES {
        return Err(NativeError::InvalidInput("DIFF_LINE_LIMIT_EXCEEDED".into()));
    }

    let left_norm: Vec<String> = left_raw
        .iter()
        .map(|l| normalize_diff_line(l, req.ignore_case, req.ignore_whitespace))
        .collect();
    let right_norm: Vec<String> = right_raw
        .iter()
        .map(|l| normalize_diff_line(l, req.ignore_case, req.ignore_whitespace))
        .collect();

    let ops = compute_diff_ops(ctx, &left_norm, &right_norm)?;
    let mut additions = 0usize;
    let mut deletions = 0usize;
    let mut changes = Vec::new();
    let mut truncated = left_trunc || right_trunc;

    for op in ops {
        match op {
            DiffOp::Equal(i) => {
                if changes.len() < MAX_DIFF_OUTPUT_LINES {
                    changes.push(DiffLine::Equal {
                        line: left_raw[i].clone(),
                    });
                } else {
                    truncated = true;
                }
            }
            DiffOp::Delete(i) => {
                deletions += 1;
                if changes.len() < MAX_DIFF_OUTPUT_LINES {
                    changes.push(DiffLine::Delete {
                        line: left_raw[i].clone(),
                    });
                } else {
                    truncated = true;
                }
            }
            DiffOp::Insert(j) => {
                additions += 1;
                if changes.len() < MAX_DIFF_OUTPUT_LINES {
                    changes.push(DiffLine::Insert {
                        line: right_raw[j].clone(),
                    });
                } else {
                    truncated = true;
                }
            }
        }
    }

    Ok(CompareFilesResponse {
        left_path: ctx.fence.relative_display(&left_verified),
        right_path: ctx.fence.relative_display(&right_verified),
        identical: additions == 0 && deletions == 0 && !truncated,
        additions,
        deletions,
        changes,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NativeExecConfig;
    use crate::native::DirectFsProvider;
    use crate::security::WorkspacePathFence;
    use std::time::{Duration, Instant};

    fn test_ctx<'a>(
        config: &'a NativeExecConfig,
        fence: &'a WorkspacePathFence,
        provider: &'a DirectFsProvider,
    ) -> NativeExecContext<'a> {
        NativeExecContext {
            config,
            fence,
            provider,
            cancel: None,
            deadline: Instant::now() + Duration::from_secs(10),
        }
    }

    fn apply_ops(a: &[String], b: &[String], ops: &[DiffOp]) -> Vec<String> {
        let mut out = Vec::new();
        for &op in ops {
            match op {
                DiffOp::Equal(i) => out.push(a[i].clone()),
                DiffOp::Insert(j) => out.push(b[j].clone()),
                DiffOp::Delete(_) => {}
            }
        }
        out
    }

    #[test]
    fn disjoint_inputs_emit_delete_all_then_insert_all() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = WorkspacePathFence::new(tmp.path()).unwrap();
        let config = NativeExecConfig::default();
        let provider = DirectFsProvider;
        let ctx = test_ctx(&config, &fence, &provider);

        let a: Vec<String> = (0..300).map(|i| format!("a{i}")).collect();
        let b: Vec<String> = (0..300).map(|i| format!("b{i}")).collect();
        let ops = compute_diff_ops(&ctx, &a, &b).unwrap();
        assert_eq!(apply_ops(&a, &b, &ops), b);
        let expected: Vec<DiffOp> = (0..300)
            .map(DiffOp::Delete)
            .chain((0..300).map(DiffOp::Insert))
            .collect();
        assert_eq!(ops, expected);
    }

    #[test]
    fn disjoint_middle_keeps_shared_prefix_and_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let fence = WorkspacePathFence::new(tmp.path()).unwrap();
        let config = NativeExecConfig::default();
        let provider = DirectFsProvider;
        let ctx = test_ctx(&config, &fence, &provider);

        let mut a: Vec<String> = vec!["head".to_string()];
        a.extend((0..100).map(|i| format!("a{i}")));
        a.push("tail".to_string());
        let mut b: Vec<String> = vec!["head".to_string()];
        b.extend((0..80).map(|i| format!("b{i}")));
        b.push("tail".to_string());

        let ops = compute_diff_ops(&ctx, &a, &b).unwrap();
        assert_eq!(apply_ops(&a, &b, &ops), b);
        assert_eq!(ops.first(), Some(&DiffOp::Equal(0)));
        assert_eq!(ops.last(), Some(&DiffOp::Equal(101)));
        assert_eq!(
            ops.iter().filter(|o| matches!(o, DiffOp::Delete(_))).count(),
            100
        );
        assert_eq!(
            ops.iter().filter(|o| matches!(o, DiffOp::Insert(_))).count(),
            80
        );
    }
}

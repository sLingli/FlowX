//! CLI 终端输出公共清洗与 Unicode 显示宽度排版工具。
//!
//! 统一为 `node scan`、`node list`、`node ping --all`、`conn list`、`rule list` 等表格命令提供：
//! - 终端控制字符（C0/C1/DEL）、双向控制符（BiDi）、行分隔符及非 Emoji 零宽格式字符清洗；
//! - 零依赖簇级显示宽度计算（覆盖 CJK 全角、BMP/增补平面宽 Emoji、`U+20E3` 按键帽、区域指示符国旗对、
//!   `VS15`/`VS16` 变体选择符与 Emoji 间 `U+200D` ZWJ 组合簇），截断时不拆半且绝不突破列宽。

fn is_emoji_zwj_component(c: char) -> bool {
    // 排除区域指示符（国旗对 0x1F1E6..=0x1F1FF）、零宽修饰符（含肤色修饰符 0x1F3FB..=0x1F3FF）
    // 以及 0x1F000..=0x1F2FF 中非宽 Emoji / 未分配区块，严格与 `char_display_width` 对齐。
    if is_regional_indicator(c) || is_zero_width_combining(c) {
        return false;
    }
    let cp = c as u32;
    is_bmp_emoji_presentation(cp)
        || matches!(
            cp,
            0x2600..=0x27BF
                | 0x2B00..=0x2BFF
                | 0x1F004
                | 0x1F0CF
                | 0x1F201..=0x1F202
                | 0x1F21A
                | 0x1F22F
                | 0x1F232..=0x1F23A
                | 0x1F250..=0x1F251
                | 0x1F300..=0x1FAFF
        )
}

fn is_stripped_non_zwj_format(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'
                | '\u{200C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                // 剔除 Unicode Tag 区间（含隐蔽文本走私 U+E0061 及分级旗标签 U+E0067..U+E007F），
                // 避免不可见字符伪造或分级旗按多字符误算 8 宽并在截断时腰斩。
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// 过滤终端控制字符（C0/C1/DEL）、Unicode 双向排版控制符、行分隔符、Tag 隐藏字符及零宽欺骗字符；
/// 仅在两个合法 Emoji 基字符之间保留 `U+200D`（ZWJ）以保持 `👩‍💻` / `👨‍👩‍👧` / `❤️‍🔥` 等组合 Emoji 完整渲染，
/// 其余位置（如普通 ASCII/文本中的 `pro\u{200D}xy.exe`、国旗间 ZWJ 或 `👩\u{200D}\u{FE0F}💻` 畸形序列）一律剔除。
pub(super) fn sanitize_terminal_text(input: &str) -> String {
    let filtered: Vec<char> = input
        .chars()
        .filter(|&c| !is_stripped_non_zwj_format(c))
        .collect();

    let mut out = String::with_capacity(input.len());
    let mut last_base: Option<char> = None;

    for (i, &c) in filtered.iter().enumerate() {
        if c == '\u{200D}' {
            let prev_is_emoji = last_base.is_some_and(is_emoji_zwj_component);
            // 与 `split_display_clusters` 严格对齐：跳过连续重复 ZWJ，紧随其后的下一个字符必须直接是
            // 合法 Emoji 基字符（而非 `\u{FE0F}` 等组合修饰符），防止畸形 `👩\u{200D}\u{FE0F}💻` 造成前后端分歧。
            let next_non_zwj = filtered[i + 1..]
                .iter()
                .copied()
                .find(|&nc| nc != '\u{200D}');
            let next_is_emoji = next_non_zwj.is_some_and(is_emoji_zwj_component);
            if prev_is_emoji && next_is_emoji && !out.ends_with('\u{200D}') {
                out.push(c);
            }
            continue;
        }
        if is_zero_width_combining(c) {
            // 丢弃没有前置基字符的孤立前导组合标记，避免污染前缀定界符 `[`/`(`/`=` 或绕过空串 `"-"` 回落
            if last_base.is_none() {
                continue;
            }
            out.push(c);
            continue;
        }
        out.push(c);
        last_base = Some(c);
    }

    out
}

/// 清洗后若为空串（例如原字段仅含控制字符或零宽字符），统一回落为 `"-"` 占位符。
pub(super) fn sanitize_terminal_or_dash(input: &str) -> String {
    let clean = sanitize_terminal_text(input);
    if clean.is_empty() {
        "-".to_string()
    } else {
        clean
    }
}

/// 保留多行文本（如 `anyhow` 错误链）中的 `\n` 换行符，对每一行分别执行终端控制符、BiDi 与 Tag 清洗，
/// 防止 stderr 夹带 ANSI 转义或 `\r` 覆盖行首。
pub(super) fn sanitize_terminal_multiline(input: &str) -> String {
    input
        .split('\n')
        .map(sanitize_terminal_text)
        .collect::<Vec<_>>()
        .join("\n")
}

fn is_zero_width_combining(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0x302A..=0x302D
            | 0x3099..=0x309A
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0x1F3FB..=0x1F3FF
            | 0xE0100..=0xE01EF
    )
}

fn is_regional_indicator(c: char) -> bool {
    matches!(c as u32, 0x1F1E6..=0x1F1FF)
}

fn is_bmp_emoji_presentation(cp: u32) -> bool {
    matches!(
        cp,
        0x231A..=0x231B
            | 0x23E9..=0x23EC
            | 0x23F0
            | 0x23F3
            | 0x25FD..=0x25FE
            | 0x2614..=0x2615
            | 0x2648..=0x2653
            | 0x267F
            | 0x2693
            | 0x26A1
            | 0x26AA..=0x26AB
            | 0x26BD..=0x26BE
            | 0x26C4..=0x26C5
            | 0x26CE
            | 0x26D4
            | 0x26EA
            | 0x26F2..=0x26F3
            | 0x26F5
            | 0x26FA
            | 0x26FD
            | 0x2705
            | 0x270A..=0x270B
            | 0x2728
            | 0x274C
            | 0x274E
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27B0
            | 0x27BF
            | 0x2B1B..=0x2B1C
            | 0x2B50
            | 0x2B55
    )
}

fn is_vs16_emoji_promotable(cp: u32) -> bool {
    matches!(
        cp,
        0x00A9 | 0x00AE | 0x2000..=0x2BFF | 0x3030 | 0x303D | 0x3297 | 0x3299 | 0x1F000..=0x1FAFF
    )
}

fn char_display_width(c: char) -> usize {
    if is_zero_width_combining(c) || c == '\u{200D}' {
        return 0;
    }
    let cp = c as u32;
    if is_bmp_emoji_presentation(cp)
        || matches!(
            cp,
            0x1100..=0x115F
                | 0x2E80..=0xA4CF
                | 0xAC00..=0xD7A3
                | 0xF900..=0xFAFF
                | 0xFE10..=0xFE19
                | 0xFE30..=0xFE6F
                | 0xFF00..=0xFF60
                | 0xFFE0..=0xFFE6
                | 0x1F004
                | 0x1F0CF
                | 0x1F18E
                | 0x1F191..=0x1F19A
                | 0x1F1E6..=0x1F1FF
                | 0x1F201..=0x1F202
                | 0x1F21A
                | 0x1F22F
                | 0x1F232..=0x1F23A
                | 0x1F250..=0x1F251
                | 0x1F300..=0x1FAFF
                | 0x20000..=0x2FFFD
                | 0x30000..=0x3FFFD
        )
    {
        2
    } else {
        1
    }
}

/// 按显示簇切分字符串并计算每簇终端列宽：
/// - 区域指示符国旗对（如 `🇺🇸`）合并为单个 2 宽簇，截断时不拆半；
/// - 基字符与后续组合变音符、日文浊音符（`U+3099..=U+309A`）、Emoji 肤色修饰符（`U+1F3FB..=U+1F3FF`）、
///   变体选择符（`VS15`/`VS16`）及按键帽组合符（`U+20E3`，如 `#️⃣`/`1️⃣`/`*️⃣`）合为一簇；
/// - Emoji 间的 `U+200D` ZWJ 序列（如 `👩‍💻`/`👨‍👩‍👧`/`❤️‍🔥`）合并为单个 2 宽簇，截断不拆裂。
pub(super) fn split_display_clusters(s: &str) -> Vec<(&str, usize)> {
    let mut clusters = Vec::new();
    let mut iter = s.char_indices().peekable();
    while let Some((start, first)) = iter.next() {
        let mut end = start + first.len_utf8();
        let mut width = char_display_width(first);

        let mut is_flag_pair = false;
        if is_regional_indicator(first)
            && let Some(&(_, next_c)) = iter.peek()
            && is_regional_indicator(next_c)
        {
            let (ni, nc) = iter.next().unwrap();
            end = ni + nc.len_utf8();
            width = 2;
            is_flag_pair = true;
        }

        let mut has_vs16 = false;
        let mut has_vs15 = false;
        let mut has_keycap = false;
        while let Some(&(_, next_c)) = iter.peek() {
            if !is_zero_width_combining(next_c) {
                break;
            }
            let (ni, nc) = iter.next().unwrap();
            end = ni + nc.len_utf8();
            if nc == '\u{FE0F}' {
                has_vs16 = true;
            } else if nc == '\u{FE0E}' {
                has_vs15 = true;
            } else if nc == '\u{20E3}' {
                has_keycap = true;
            }
        }

        let is_emoji_base = !is_flag_pair && is_emoji_zwj_component(first);
        let mut has_zwj = false;
        while is_emoji_base && let Some(&(_, '\u{200D}')) = iter.peek() {
            let mut lookahead = iter.clone();
            let _ = lookahead.next();
            if let Some((_, next_base)) = lookahead.next()
                && is_emoji_zwj_component(next_base)
            {
                let _ = iter.next(); // consume '\u{200D}'
                let (bi, bc) = iter.next().unwrap();
                end = bi + bc.len_utf8();
                width = 2;
                has_zwj = true;
                while let Some(&(_, comb)) = iter.peek() {
                    if !is_zero_width_combining(comb) {
                        break;
                    }
                    let (ci, cc) = iter.next().unwrap();
                    end = ci + cc.len_utf8();
                }
            } else {
                break;
            }
        }

        if (has_keycap && matches!(first, '0'..='9' | '#' | '*'))
            || (has_vs16 && is_vs16_emoji_promotable(first as u32))
        {
            width = 2;
        } else if has_vs15 && !has_keycap && !has_zwj && is_bmp_emoji_presentation(first as u32) {
            width = 1;
        }

        clusters.push((&s[start..end], width));
    }
    clusters
}

#[cfg(test)]
pub(super) fn str_display_width(s: &str) -> usize {
    split_display_clusters(s).into_iter().map(|(_, w)| w).sum()
}

/// 清洗并按固定终端显示列宽截断/填充单元格，超宽时追加 `...` 且绝不突破列宽边界或拆断多码点簇。
pub(super) fn fit_terminal_cell(input: &str, col_width: usize) -> String {
    let clean = sanitize_terminal_text(input);
    let clusters: Vec<(&str, usize)> = split_display_clusters(&clean)
        .into_iter()
        // 未超宽与截断路径统一丢弃前导孤立零宽字符，防止组合标记污染前一列空格分隔符
        .skip_while(|&(_, cw)| cw == 0)
        .collect();
    let total_w: usize = clusters.iter().map(|(_, w)| *w).sum();
    if total_w <= col_width {
        let mut out = String::with_capacity(clean.len() + (col_width - total_w));
        for (cluster, _) in clusters {
            out.push_str(cluster);
        }
        for _ in 0..(col_width - total_w) {
            out.push(' ');
        }
        return out;
    }

    let suffix = if col_width >= 3 { "..." } else { "" };
    let budget = col_width.saturating_sub(suffix.len());
    let mut out = String::new();
    let mut used = 0usize;
    for (cluster, cw) in clusters {
        if cw > 0 && used + cw > budget {
            break;
        }
        out.push_str(cluster);
        used += cw;
    }
    out.push_str(suffix);
    used += suffix.len();
    for _ in 0..col_width.saturating_sub(used) {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_keycap_zwj_and_spoof_sanitization() {
        // Keycap Emoji (#️⃣, 1️⃣, *️⃣, 以及无 VS16 的 1⃣) 必须识别为 2 宽簇
        assert_eq!(
            fit_terminal_cell("#\u{FE0F}\u{20E3}proxy", 10),
            "#\u{FE0F}\u{20E3}proxy   "
        );
        assert_eq!(
            fit_terminal_cell("1\u{FE0F}\u{20E3}*\u{FE0F}\u{20E3}ok", 8),
            "1\u{FE0F}\u{20E3}*\u{FE0F}\u{20E3}ok  "
        );
        assert_eq!(fit_terminal_cell("1\u{20E3}ok", 6), "1\u{20E3}ok  ");
        assert_eq!(
            fit_terminal_cell(
                "#\u{FE0F}\u{20E3}1\u{FE0F}\u{20E3}2\u{FE0F}\u{20E3}3\u{FE0F}\u{20E3}",
                7
            ),
            "#\u{FE0F}\u{20E3}1\u{FE0F}\u{20E3}..."
        );

        // Emoji 间 ZWJ（👩‍💻 / ❤️‍🔥 / 👨‍👩‍👧‍👦）合并为单 2 宽簇且截断不拆裂
        assert_eq!(
            fit_terminal_cell("\u{1F469}\u{200D}\u{1F4BB}proxy", 10),
            "\u{1F469}\u{200D}\u{1F4BB}proxy   "
        );
        assert_eq!(
            fit_terminal_cell("\u{2764}\u{FE0F}\u{200D}\u{1F525}ok", 6),
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}ok  "
        );
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}";
        let four_families = format!("{family}{family}{family}{family}");
        assert_eq!(
            fit_terminal_cell(&four_families, 7),
            format!("{family}{family}...")
        );

        // 连续重复 ZWJ 折叠为单个合法连接符，非 Emoji 文本中的游离 ZWJ 仍被彻底剔除
        assert_eq!(
            sanitize_terminal_text("\u{1F469}\u{200D}\u{200D}\u{1F4BB}"),
            "\u{1F469}\u{200D}\u{1F4BB}"
        );
        assert_eq!(sanitize_terminal_text("pro\u{200D}xy.exe"), "proxy.exe");
        assert_eq!(
            sanitize_terminal_text("\u{1F468}\u{200D}abc"),
            "\u{1F468}abc"
        );

        // 1. 区域指示符（国旗）与肤色修饰符不得作为 ZWJ 组件，避免拆裂国旗或误合为 2 宽
        assert_eq!(sanitize_terminal_text("🇺🇸\u{200D}🇺🇸"), "🇺🇸🇺🇸");
        assert_eq!(fit_terminal_cell("🇺🇸\u{200D}🇺🇸ok", 8), "🇺🇸🇺🇸ok  ");
        assert_eq!(sanitize_terminal_text("🇺🇸\u{200D}🔥"), "🇺🇸🔥");
        assert_eq!(fit_terminal_cell("🇺🇸\u{200D}🔥ok", 8), "🇺🇸🔥ok  ");
        // 合法肤色 Emoji + ZWJ + Emoji 仍正常合并为单 2 宽簇
        assert_eq!(
            fit_terminal_cell("\u{1F468}\u{1F3FD}\u{200D}\u{1F4BB}ok", 6),
            "\u{1F468}\u{1F3FD}\u{200D}\u{1F4BB}ok  "
        );

        // 2. Unicode Tag (U+E0000..=U+E007F) 隐蔽走私与分级旗统一剔除，防止宽度膨胀或截断腰斩
        assert_eq!(sanitize_terminal_text("pro\u{E0061}\u{E0062}xy"), "proxy");
        let england_flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert_eq!(sanitize_terminal_text(england_flag), "\u{1F3F4}");
        assert_eq!(
            fit_terminal_cell(&format!("{england_flag}ok"), 6),
            "\u{1F3F4}ok  "
        );

        // 3. VS15 + ZWJ 不得将已合并 ZWJ 簇降为 1 宽；畸形 `👩\u{200D}\u{FE0F}💻` 清洗与簇宽保持一致（4 宽）
        assert_eq!(
            fit_terminal_cell("\u{26A1}\u{FE0E}\u{200D}\u{1F525}ok", 6),
            "\u{26A1}\u{FE0E}\u{200D}\u{1F525}ok  "
        );
        assert_eq!(
            sanitize_terminal_text("\u{1F469}\u{200D}\u{FE0F}\u{1F4BB}"),
            "\u{1F469}\u{FE0F}\u{1F4BB}"
        );
        assert_eq!(
            fit_terminal_cell("\u{1F469}\u{200D}\u{FE0F}\u{1F4BB}ok", 8),
            "\u{1F469}\u{FE0F}\u{1F4BB}ok  "
        );

        // 4. 孤立前导零宽组合字符在清洗阶段即被剥离，确保 `sanitize_terminal_or_dash` 正确回落 `"-"`
        assert_eq!(sanitize_terminal_text("\u{0301}\u{FE0F}"), "");
        assert_eq!(sanitize_terminal_or_dash("\u{0301}\u{FE0F}"), "-");
        assert_eq!(fit_terminal_cell("\u{0301}ok", 5), "ok   ");
        // 非 Emoji / 1 宽区块（0x1F100、0x1F200）不得作为 ZWJ 组件保留连接符或折合为 2 宽
        assert_eq!(
            sanitize_terminal_text("\u{1F100}\u{200D}\u{1F525}"),
            "\u{1F100}\u{1F525}"
        );
        assert_eq!(
            sanitize_terminal_text("\u{1F200}\u{200D}\u{1F525}"),
            "\u{1F200}\u{1F525}"
        );
        assert_eq!(
            fit_terminal_cell("\u{1F200}\u{200D}\u{1F525}ok", 6),
            "\u{1F200}\u{1F525}ok "
        );

        // 5. 全控制符回落占位与多行错误清洗保留 `\n`
        assert_eq!(sanitize_terminal_or_dash("\x07\u{202E}\u{200B}"), "-");
        assert_eq!(
            sanitize_terminal_multiline("\x1b[31mboom\r\nCaused by:\n  \u{202E}bad"),
            "[31mboom\nCaused by:\n  bad"
        );
    }
}

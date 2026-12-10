//! The subset of Go's `fmt.Sprintf` that cobra's completion templates use: `%%`, `%s`, `%d`,
//! explicit argument indexes (`%[2]s`) and a left-justified width (`%-36s`, `%-36[1]s`).
//! Arguments are passed already formatted (an int as its decimal text).

pub fn sprintf(format: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(format.len() + 64);
    let mut arg_num = 0usize;
    let mut chars = format.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        // Flags: only '-'.
        let mut minus = false;
        while let Some(&(_, '-')) = chars.peek() {
            minus = true;
            chars.next();
        }
        let mut width = 0usize;
        while let Some(&(_, d)) = chars.peek() {
            let Some(v) = d.to_digit(10) else { break };
            width = width * 10 + v as usize;
            chars.next();
        }
        if let Some(&(_, '[')) = chars.peek() {
            chars.next();
            let mut n = 0usize;
            while let Some((_, d)) = chars.next() {
                if d == ']' {
                    break;
                }
                n = n * 10 + d.to_digit(10).unwrap_or(0) as usize;
            }
            arg_num = n.saturating_sub(1);
        }
        let Some((_, verb)) = chars.next() else {
            out.push_str("%!(NOVERB)");
            break;
        };
        if verb == '%' {
            out.push('%');
            continue;
        }
        let arg = args.get(arg_num).copied().unwrap_or("");
        arg_num += 1;
        let pad = width.saturating_sub(arg.chars().count());
        if !minus {
            out.extend(std::iter::repeat_n(' ', pad));
        }
        out.push_str(arg);
        if minus {
            out.extend(std::iter::repeat_n(' ', pad));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::sprintf;

    #[test]
    fn verbs() {
        assert_eq!(sprintf("%[2]s-%[1]s %s %%", &["a", "b"]), "b-a b %");
        assert_eq!(sprintf("[%-6s]", &["ab"]), "[ab    ]");
        assert_eq!(sprintf("[%-6[1]s]%[1]s", &["ab"]), "[ab    ]ab");
        assert_eq!(sprintf("%s %s", &["x", "y"]), "x y");
    }
}

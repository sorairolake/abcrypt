// SPDX-FileCopyrightText: 2023 Shun Sakai
//
// SPDX-License-Identifier: GPL-3.0-or-later

pub trait StringExt {
    /// Removes trailing newline.
    fn remove_newline(&mut self);
}

impl StringExt for String {
    fn remove_newline(&mut self) {
        let len = self.trim_end_matches(&['\r', '\n'][..]).len();
        self.truncate(len);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_lf() {
        let mut string = "Hello, world!\n".into();
        string.remove_newline();
        assert_eq!(string, "Hello, world!");
    }

    #[test]
    fn remove_cr_lf() {
        let mut string = "Hello, world!\r\n".into();
        string.remove_newline();
        assert_eq!(string, "Hello, world!");
    }

    #[test]
    fn remove_cr() {
        let mut string = "Hello, world!\r".into();
        string.remove_newline();
        assert_eq!(string, "Hello, world!");
    }
}

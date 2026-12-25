//! Internationalisation minimaliste et zéro allocation (Français / Anglais).

use serde::{Deserialize, Serialize};

/// Langue d'affichage de l'interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Fr,
    En,
}

impl Lang {
    pub const fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }
}

/// Retourne la chaîne traduite sans allocation.
pub const fn tr(lang: Lang, fr: &'static str, en: &'static str) -> &'static str {
    match lang {
        Lang::Fr => fr,
        Lang::En => en,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tr_selects_expected_language_and_serializes() {
        assert_eq!(tr(Lang::Fr, "Accueil", "Home"), "Accueil");
        assert_eq!(tr(Lang::En, "Accueil", "Home"), "Home");
        assert_eq!(serde_json::to_string(&Lang::Fr).unwrap(), "\"fr\"");
        assert_eq!(serde_json::to_string(&Lang::En).unwrap(), "\"en\"");
        assert_eq!(serde_json::from_str::<Lang>("\"en\"").unwrap(), Lang::En);
    }
}

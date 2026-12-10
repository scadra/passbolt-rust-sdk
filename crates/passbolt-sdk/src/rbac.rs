// Passbolt ~ Open source password manager for teams
// Copyright (c) Passbolt SA (https://www.passbolt.com)
//
// Licensed under GNU Affero General Public License version 3 of the or any later version.
// For full copyright and license information, please see the LICENSE
// Redistributions of files must retain the above copyright notice.
//
// @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
// @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
// @link          https://www.passbolt.com Passbolt(tm)
// @since         0.2.0

//! Roles and role-based access control (RBAC): what each role may do in the interface of a
//! client (`UiAction`) and through the API (`Action`), as the browser extension reads it.
//!
//! The SDK reads the rules; what a client makes of them (an action it always denies) is its own.

use serde::{Deserialize, Serialize};

use crate::client::PassboltSdk;
use crate::error::PassboltError;
use crate::http::HttpClient;
use crate::types::Role;

/// What a rule lets a role do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum ControlFunction {
    Allow,
    Deny,
    /// Allowed to a user who manages at least one group.
    AllowIfGroupManagerInOneGroup,
    /// A control function this SDK does not know, as the server names it.
    Other(String),
}

impl From<String> for ControlFunction {
    fn from(name: String) -> Self {
        match name.as_str() {
            "Allow" => Self::Allow,
            "Deny" => Self::Deny,
            "AllowIfGroupManagerInOneGroup" => Self::AllowIfGroupManagerInOneGroup,
            _ => Self::Other(name),
        }
    }
}

impl From<ControlFunction> for String {
    fn from(control_function: ControlFunction) -> Self {
        match control_function {
            ControlFunction::Allow => "Allow".into(),
            ControlFunction::Deny => "Deny".into(),
            ControlFunction::AllowIfGroupManagerInOneGroup => {
                "AllowIfGroupManagerInOneGroup".into()
            }
            ControlFunction::Other(name) => name,
        }
    }
}

/// An action of the interface of a client: `Folders.use`, `Users.viewWorkspace`...
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct UiAction {
    pub id: String,
    pub name: String,
}

/// An action of the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Action {
    pub id: String,
    pub name: String,
}

/// A rule: what a role may do of one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Rbac {
    pub id: String,
    pub role_id: String,
    /// `UiAction` or `Action`.
    pub foreign_model: String,
    pub foreign_id: String,
    pub control_function: ControlFunction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_action: Option<UiAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
}

impl Rbac {
    /// The name of the action of the rule, interface or API.
    #[must_use]
    pub fn action_name(&self) -> Option<&str> {
        self.ui_action
            .as_ref()
            .map(|ui_action| ui_action.name.as_str())
            .or_else(|| self.action.as_ref().map(|action| action.name.as_str()))
    }
}

/// The control function of the interface action `ui_action` among `rbacs`; `None` when no rule
/// names it (the browser extension then allows it, but for the actions it denies by default).
#[must_use]
pub fn ui_action_control<'a>(rbacs: &'a [Rbac], ui_action: &str) -> Option<&'a ControlFunction> {
    rbacs
        .iter()
        .find(|rbac| {
            rbac.ui_action
                .as_ref()
                .is_some_and(|action| action.name == ui_action)
        })
        .map(|rbac| &rbac.control_function)
}

const CONTAIN_ACTIONS: &str = "contain[ui_action]=1&contain[action]=1";

impl<H: HttpClient> PassboltSdk<H> {
    /// The roles of the organization.
    pub async fn get_roles(&self) -> Result<Vec<Role>, PassboltError> {
        self.get("/roles.json").await
    }

    /// The rules of the role of the current user, with their actions.
    pub async fn get_my_rbacs(&self) -> Result<Vec<Rbac>, PassboltError> {
        self.get(&format!("/rbacs/me.json?{CONTAIN_ACTIONS}")).await
    }

    /// The rules of every role, with their actions (an administrator's view).
    pub async fn get_rbacs(&self) -> Result<Vec<Rbac>, PassboltError> {
        self.get(&format!("/rbacs.json?{CONTAIN_ACTIONS}")).await
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;

    use super::*;

    #[rstest]
    #[case::allow("Allow", ControlFunction::Allow)]
    #[case::deny("Deny", ControlFunction::Deny)]
    #[case::group_manager(
        "AllowIfGroupManagerInOneGroup",
        ControlFunction::AllowIfGroupManagerInOneGroup
    )]
    #[case::unknown("AllowOnTuesdays", ControlFunction::Other("AllowOnTuesdays".into()))]
    fn test_a_control_function_is_read_and_written_by_its_name(
        #[case] name: &str,
        #[case] expected: ControlFunction,
    ) {
        let read: ControlFunction = serde_json::from_value(json!(name)).unwrap();

        assert_eq!(read, expected);
        assert_eq!(serde_json::to_value(&read).unwrap(), json!(name));
    }

    fn rule(ui_action: &str, control_function: &str) -> Rbac {
        serde_json::from_value(json!({
            "id": "r1", "role_id": "role", "foreign_model": "UiAction", "foreign_id": "a1",
            "control_function": control_function,
            "ui_action": {"id": "a1", "name": ui_action},
        }))
        .unwrap()
    }

    #[test]
    fn test_the_control_of_an_interface_action_is_found_by_its_name() {
        let rbacs = [
            rule("Folders.use", "Allow"),
            rule("Users.viewWorkspace", "Deny"),
        ];

        assert_eq!(
            ui_action_control(&rbacs, "Users.viewWorkspace"),
            Some(&ControlFunction::Deny)
        );
        assert_eq!(rbacs[0].action_name(), Some("Folders.use"));
        assert_eq!(ui_action_control(&rbacs, "Tags.use"), None);
    }
}

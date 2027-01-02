//! Name or delete a folder.

use bitwarden_core::{Client, key_management::SymmetricKeySlotId};
use bitwarden_crypto::PrimitiveEncryptable;
use bitwarden_vault::{Folder, FolderId, FolderView};
use recludat_core::{
    error::{Denied, Refusal, Stop},
    folder,
};

use super::Written;

/// Encrypt a name that no other folder has. `own` is the folder to rename.
pub(super) fn name_folder(
    client: &Client,
    name: String,
    own: Option<FolderId>,
    folders: &[Folder],
) -> Result<Written, Stop> {
    let store = client.internal.get_key_store();
    let mut unchanged = false;
    let mut used = false;
    for folder in folders {
        let view: FolderView = store.decrypt(folder).map_err(|_| Denied)?;
        // An unreadable name could hide a duplicate.
        if view.name.is_empty() {
            return Err(Denied.into());
        }
        if view.name == name {
            if own.is_some() && view.id == own {
                unchanged = true;
            } else {
                used = true;
            }
        }
    }
    if unchanged {
        return Ok(Written::Unchanged);
    }
    if used {
        return Err(Refusal::NameInUse.into());
    }
    let name = name
        .encrypt(&mut store.context(), SymmetricKeySlotId::User)
        .map_err(|_| Denied)?;
    let name = serde_json::to_value(name).map_err(|_| Denied)?;
    Ok(Written::Named(name))
}

/// Find out if Bitwarden's apps show another folder below this one.
pub(super) fn delete_folder(
    client: &Client,
    id: FolderId,
    folders: &[Folder],
) -> Result<Written, Stop> {
    let store = client.internal.get_key_store();
    let mut parent = None;
    let mut names = Vec::new();
    for folder in folders {
        let view: FolderView = store.decrypt(folder).map_err(|_| Denied)?;
        // An unreadable name could hide a nested folder.
        if view.name.is_empty() {
            return Err(Denied.into());
        }
        if view.id == Some(id) {
            parent = Some(view.name);
        } else {
            names.push(view.name);
        }
    }
    let parent = parent.ok_or(Denied)?;
    if names.iter().any(|name| folder::is_below(name, &parent)) {
        return Err(Refusal::FolderNotEmpty.into());
    }
    Ok(Written::Checked)
}

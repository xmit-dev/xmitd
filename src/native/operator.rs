use anyhow::{Result, bail, ensure};
use object_store::{ObjectStoreExt, path::Path};
use std::{env, io::Write};

pub async fn objects() -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    let [action, name, rest @ ..] = args.as_slice() else {
        bail!("Usage: xmitd objects has|get|delete KEY | put KEY FILE");
    };
    let key = Path::parse(name)?;
    ensure!(!key.as_ref().is_empty(), "An object key is required");
    let store = super::object_store()?;
    match (action.as_str(), rest) {
        ("has", []) => match store.head(&key).await {
            Ok(_) => println!("true"),
            Err(object_store::Error::NotFound { .. }) => println!("false"),
            Err(error) => return Err(error.into()),
        },
        ("get", []) => {
            let data = store.get(&key).await?.bytes().await?;
            std::io::stdout().lock().write_all(&data)?;
        }
        ("put", [_]) | ("delete", []) => {
            ensure!(
                env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
                "Object writes are disabled"
            );
            if let Some((scope, _, _)) = super::gc::key_info(&key) {
                super::gc::protect_scope(&crate::catalog::Catalog::from_env()?, scope).await?;
            }
            if let [file] = rest {
                let data = std::fs::read(file)?;
                tokio::time::timeout(super::gc::WRITE_TIMEOUT, store.put(&key, data.into()))
                    .await??;
            } else {
                tokio::time::timeout(super::gc::WRITE_TIMEOUT, store.delete(&key)).await??;
            }
        }
        _ => bail!("Usage: xmitd objects has|get|delete KEY | put KEY FILE"),
    }
    Ok(())
}

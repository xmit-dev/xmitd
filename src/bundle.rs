use std::collections::BTreeMap;

use minicbor::{Decoder, Encoder};
use serde::Serialize;

pub type Hash = [u8; 32];
type BundleResult<T> = Result<T, &'static str>;

#[derive(Debug, Default)]
pub enum Node {
    #[default]
    Empty,
    Directory(BTreeMap<String, Node>),
    File(Hash),
}

#[derive(Serialize)]
pub struct Entry<'a> {
    name: &'a str,
    directory: bool,
}

impl Node {
    pub fn decode(bytes: &[u8]) -> BundleResult<Self> {
        let mut decoder = Decoder::new(bytes);
        let node = Self::decode_node(&mut decoder, 32).map_err(|_| "Invalid xmit bundle")?;
        if matches!(node, Self::File(_)) || decoder.position() != bytes.len() {
            return Err("Invalid xmit bundle root");
        }
        Ok(node)
    }

    fn decode_node(decoder: &mut Decoder<'_>, depth: u8) -> Result<Self, minicbor::decode::Error> {
        use minicbor::decode::Error;
        let invalid = || Error::message("invalid xmit node");
        let fields = decoder.map()?.ok_or_else(invalid)?;
        match fields {
            0 => Ok(Self::Empty),
            1 => match decoder.u8()? {
                1 if depth > 0 => {
                    let count = decoder.map()?.ok_or_else(invalid)?;
                    let mut children = BTreeMap::new();
                    for _ in 0..count {
                        let name = decoder.str()?.to_owned();
                        let child = Self::decode_node(decoder, depth - 1)?;
                        if children.insert(name, child).is_some() {
                            return Err(invalid());
                        }
                    }
                    if children.is_empty() {
                        Ok(Self::Empty)
                    } else {
                        Ok(Self::Directory(children))
                    }
                }
                2 => Ok(Self::File(
                    decoder.bytes()?.try_into().map_err(|_| invalid())?,
                )),
                _ => Err(invalid()),
            },
            _ => Err(invalid()),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new(Vec::new());
        self.encode_node(&mut encoder)
            .expect("writing to a vector is infallible");
        encoder.into_writer()
    }

    fn encode_node(
        &self,
        encoder: &mut Encoder<Vec<u8>>,
    ) -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
        match self {
            Self::Empty => {
                encoder.map(0)?;
            }
            Self::File(hash) => {
                encoder.map(1)?.u8(2)?.bytes(hash)?;
            }
            Self::Directory(children) => {
                encoder.map(1)?.u8(1)?.map(children.len() as u64)?;
                // fxamacker CanonicalEncOptions sorts CBOR text keys by encoded length, then bytes.
                let mut entries: Vec<_> = children.iter().collect();
                entries.sort_unstable_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then(a.cmp(b)));
                for (name, child) in entries {
                    encoder.str(name)?;
                    child.encode_node(encoder)?;
                }
            }
        }
        Ok(())
    }

    pub fn get(&self, mut path: impl Iterator<Item = impl AsRef<str>>) -> Option<&Self> {
        match path.next() {
            None => Some(self),
            Some(component) => match self {
                Self::Directory(children) => children.get(component.as_ref())?.get(path),
                _ => None,
            },
        }
    }

    pub fn hashes(&self, hashes: &mut std::collections::BTreeSet<Hash>) {
        match self {
            Self::Directory(children) => {
                for child in children.values() {
                    child.hashes(hashes);
                }
            }
            Self::File(hash) => {
                hashes.insert(*hash);
            }
            Self::Empty => {}
        }
    }

    pub fn entries(&self) -> Option<Vec<Entry<'_>>> {
        match self {
            Self::Empty => Some(Vec::new()),
            Self::Directory(children) => {
                let mut entries: Vec<_> = children
                    .iter()
                    .map(|(name, node)| Entry {
                        name,
                        directory: !matches!(node, Self::File(_)),
                    })
                    .collect();
                entries.sort_by_key(|entry| !entry.directory);
                Some(entries)
            }
            Self::File(_) => None,
        }
    }

    pub fn put(&mut self, path: &[&str], hash: Hash) -> BundleResult<()> {
        let Some((first, rest)) = path.split_first() else {
            if matches!(self, Self::Directory(_) | Self::Empty) {
                // An empty legacy node denotes an empty directory.
                return Err("A directory already has that name");
            }
            *self = Self::File(hash);
            return Ok(());
        };
        if matches!(self, Self::Empty) {
            *self = Self::Directory(BTreeMap::new());
        }
        let Self::Directory(children) = self else {
            return Err("A file blocks this directory");
        };
        if let Some(child) = children.get_mut(*first) {
            child.put(rest, hash)
        } else if rest.is_empty() {
            children.insert((*first).to_owned(), Self::File(hash));
            Ok(())
        } else {
            children
                .entry((*first).to_owned())
                .or_default()
                .put(rest, hash)
        }
    }
}

pub fn components(path: &str, root_allowed: bool) -> BundleResult<Vec<&str>> {
    if root_allowed && path.is_empty() {
        return Ok(Vec::new());
    }
    let components: Vec<_> = path.split('/').collect();
    if path.len() > 4096
        || components.len() > 32
        || components.iter().any(|name| {
            name.is_empty()
                || *name == "."
                || *name == ".."
                || name.len() > 255
                || name.chars().any(char::is_control)
        })
    {
        return Err("Invalid site-relative path");
    }
    Ok(components)
}

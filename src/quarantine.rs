//! Marks downloaded files with com.apple.quarantine, as browsers do, so
//! Gatekeeper and XProtect check them when they are opened.

use std::path::Path;

use objc2::msg_send;
use objc2::rc::Retained;
use objc2_foundation::{
    NSError, NSMutableDictionary, NSString, NSURL, NSURLQuarantinePropertiesKey,
};
use url::Url;

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    static kLSQuarantineAgentNameKey: &'static NSString;
    static kLSQuarantineTypeKey: &'static NSString;
    static kLSQuarantineTypeWebDownload: &'static NSString;
    static kLSQuarantineDataURLKey: &'static NSString;
    static kLSQuarantineOriginURLKey: &'static NSString;
}

/// Quarantine `path`, which was downloaded from `data_url` after starting at
/// `origin_url`. LaunchServices writes the xattr and the QuarantineEventsV2 entry.
pub fn mark(path: &Path, data_url: &Url, origin_url: &Url) -> Result<(), String> {
    let path_str = path.to_str().ok_or("output path is not UTF-8")?;
    // SAFETY: the keys are CoreServices CFString constants, toll-free bridged
    // to NSString; every object passed to Foundation is a valid NSString/NSURL.
    unsafe {
        let props = NSMutableDictionary::<NSString, objc2::runtime::AnyObject>::new();
        let set = |key: &NSString, value: &objc2::runtime::AnyObject| {
            let _: () = msg_send![&*props, setObject: value, forKey: key];
        };
        set(kLSQuarantineAgentNameKey, &NSString::from_str("safecurl"));
        set(kLSQuarantineTypeKey, kLSQuarantineTypeWebDownload);
        for (key, url) in [
            (kLSQuarantineDataURLKey, data_url),
            (kLSQuarantineOriginURLKey, origin_url),
        ] {
            if let Some(nsurl) =
                NSURL::URLWithString(&NSString::from_str(without_credentials(url).as_str()))
            {
                set(key, &nsurl);
            }
        }

        let file = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let result: Result<(), Retained<NSError>> = msg_send![
            &*file,
            setResourceValue: &*props,
            forKey: NSURLQuarantinePropertiesKey,
            error: _
        ];
        result.map_err(|e| e.localizedDescription().to_string())
    }
}

/// Don't record user:password in the quarantine database.
fn without_credentials(url: &Url) -> Url {
    let mut url = url.clone();
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url
}

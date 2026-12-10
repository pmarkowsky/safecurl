//! Safari's private Safe Browsing stack (SafariSafeBrowsing.framework).
//! Interfaces come from research-playground/safebrowsing-probe (macOS 27.2).

use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use block2::RcBlock;
use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject};
use objc2_foundation::{NSError, NSString, NSURL};

const FRAMEWORK: &CStr =
    c"/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/SafariSafeBrowsing";
const RTLD_NOW: c_int = 2;

unsafe extern "C" {
    fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    fn CFRunLoopRunInMode(mode: *const c_void, seconds: f64, return_after_source: u8) -> i32;
}

#[derive(Debug, Default)]
pub struct Threats {
    pub phishing: bool,
    pub malware: bool,
    pub unwanted_software: bool,
    pub known_unsafe: bool,
}

impl Threats {
    pub fn labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        if self.phishing {
            labels.push("phishing");
        }
        if self.malware {
            labels.push("malware");
        }
        if self.unwanted_software {
            labels.push("unwanted-software");
        }
        if self.known_unsafe && labels.is_empty() {
            labels.push("known-unsafe");
        }
        labels
    }

    pub fn is_unsafe(&self) -> bool {
        !self.labels().is_empty()
    }
}

#[derive(Debug)]
pub struct ProviderResult {
    pub provider: String,
    pub threats: Threats,
}

#[derive(Debug)]
pub struct Verdict {
    pub threats: Threats,
    pub providers: Vec<ProviderResult>,
}

pub struct Checker {
    context: Retained<AnyObject>,
    timeout: Duration,
}

impl Checker {
    pub fn new(timeout: Duration) -> Result<Self, String> {
        // SAFETY: dlopen of a system framework path; the class and selector
        // are checked before use.
        unsafe {
            if dlopen(FRAMEWORK.as_ptr(), RTLD_NOW).is_null() {
                let msg = CStr::from_ptr(dlerror()).to_string_lossy().into_owned();
                return Err(format!("can't load SafariSafeBrowsing.framework: {msg}"));
            }
            let cls = AnyClass::get(c"SSBLookupContext")
                .ok_or("SSBLookupContext is missing from this macOS build")?;
            let context: Option<Retained<AnyObject>> = msg_send![cls, sharedLookupContext];
            let context = context.ok_or("SSBLookupContext sharedLookupContext returned nil")?;
            Ok(Self { context, timeout })
        }
    }

    pub fn check(&self, url: &str) -> Result<Verdict, String> {
        let slot: Arc<Mutex<Option<Result<Verdict, String>>>> = Arc::default();
        let block = {
            let slot = slot.clone();
            RcBlock::new(move |result: *mut AnyObject, error: *mut NSError| {
                // SAFETY: the framework passes a valid SSBLookupResult or
                // NSError (or nil) that lives for the duration of the call.
                let outcome = unsafe { read_result(result, error) };
                slot.lock().unwrap().get_or_insert(outcome);
            })
        };

        // SAFETY: selector and block signature come from the recovered
        // interface. ignoreEnableState 0 is what _forceLookUpURL: passes; it
        // checks even when Safari's fraudulent-website warning is off.
        unsafe {
            let nsurl = NSURL::URLWithString(&NSString::from_str(url))
                .ok_or_else(|| format!("NSURL rejected {url}"))?;
            let _: () = msg_send![
                &*self.context,
                _lookUpURL: &*nsurl,
                isMainFrame: true,
                hasHighConfidenceOfSafety: false,
                ignoreEnableState: 0i32,
                completionHandler: &*block
            ];
        }

        // The handler may be dispatched to the main queue, so pump the main
        // run loop while waiting.
        let deadline = Instant::now() + self.timeout;
        loop {
            if let Some(outcome) = slot.lock().unwrap().take() {
                return outcome;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out after {}s waiting for the Safe Browsing service",
                    self.timeout.as_secs_f64()
                ));
            }
            let started = Instant::now();
            // SAFETY: called on the main thread with a CF constant mode.
            unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, 1) };
            if started.elapsed() < Duration::from_millis(5) {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

unsafe fn read_threats(obj: &AnyObject) -> Threats {
    unsafe {
        Threats {
            phishing: msg_send![obj, isPhishing],
            malware: msg_send![obj, isMalware],
            unwanted_software: msg_send![obj, isUnwantedSoftware],
            known_unsafe: msg_send![obj, isKnownToBeUnsafe],
        }
    }
}

unsafe fn read_result(result: *mut AnyObject, error: *mut NSError) -> Result<Verdict, String> {
    unsafe {
        if let Some(error) = error.as_ref() {
            return Err(error.localizedDescription().to_string());
        }
        let result = result.as_ref().ok_or("lookup returned no result")?;
        let threats = read_threats(result);

        let mut providers = Vec::new();
        let services: Option<Retained<AnyObject>> = msg_send![result, serviceLookupResults];
        if let Some(services) = services {
            let count: usize = msg_send![&*services, count];
            for i in 0..count {
                let service: Retained<AnyObject> = msg_send![&*services, objectAtIndex: i];
                let name: Option<Retained<NSString>> = msg_send![&*service, provider];
                providers.push(ProviderResult {
                    provider: name.map_or_else(|| "?".into(), |n| n.to_string()),
                    threats: read_threats(&service),
                });
            }
        }
        Ok(Verdict { threats, providers })
    }
}

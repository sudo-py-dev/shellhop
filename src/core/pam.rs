use libc::{c_char, c_int, c_void};
use std::ffi::{CStr, CString};
use std::ptr::{self, NonNull};
use zeroize::Zeroizing;

const SUCCESS: c_int = 0;
const BUFFER_ERROR: c_int = 5;
const CONVERSATION_ERROR: c_int = 19;
const DISALLOW_NULL_TOKEN: c_int = 1;
const PROMPT_PASSWORD: c_int = 1;
const PROMPT_USERNAME: c_int = 2;
const ERROR_MESSAGE: c_int = 3;
const INFORMATION: c_int = 4;
const MAX_MESSAGES: usize = 32;

// Linux-PAM's public ABI from security/pam_appl.h and security/_pam_types.h.
#[repr(C)]
struct Message {
    style: c_int,
    _text: *const c_char,
}

#[repr(C)]
struct Response {
    text: *mut c_char,
    code: c_int,
}

#[repr(C)]
struct Conversation {
    callback: unsafe extern "C" fn(
        c_int,
        *const *const Message,
        *mut *mut Response,
        *mut c_void,
    ) -> c_int,
    data: *mut c_void,
}

#[link(name = "libpam.so.0", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn pam_start(
        service: *const c_char,
        user: *const c_char,
        conv: *const Conversation,
        handle: *mut *mut c_void,
    ) -> c_int;
    fn pam_authenticate(handle: *mut c_void, flags: c_int) -> c_int;
    fn pam_acct_mgmt(handle: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(handle: *mut c_void, status: c_int) -> c_int;
}

struct Credentials<'a> {
    user: &'a CStr,
    password: &'a CStr,
}

pub(super) fn verify(user: &str, password: &str) -> bool {
    if user.is_empty() || password.is_empty() {
        return false;
    }
    let Ok(user) = CString::new(user) else {
        return false;
    };
    let mut password_bytes = Zeroizing::new(Vec::with_capacity(password.len() + 1));
    password_bytes.extend_from_slice(password.as_bytes());
    password_bytes.push(0);
    let Ok(password) = CStr::from_bytes_with_nul(&password_bytes) else {
        return false;
    };
    let credentials = Credentials {
        user: &user,
        password,
    };
    let conversation = Conversation {
        callback: respond,
        data: ptr::from_ref(&credentials).cast_mut().cast(),
    };
    let mut handle = ptr::null_mut();

    // SAFETY: The borrowed credentials and conversation live until pam_end.
    // Only a successfully opened PAM handle is used for subsequent calls.
    unsafe {
        if pam_start(c"login".as_ptr(), user.as_ptr(), &conversation, &mut handle) != SUCCESS {
            return false;
        }
        let mut status = pam_authenticate(handle, DISALLOW_NULL_TOKEN);
        if status == SUCCESS {
            status = pam_acct_mgmt(handle, 0);
        }
        pam_end(handle, status) == SUCCESS && status == SUCCESS
    }
}

unsafe extern "C" fn respond(
    count: c_int,
    messages: *const *const Message,
    output: *mut *mut Response,
    data: *mut c_void,
) -> c_int {
    let count = count as usize;
    if !(1..=MAX_MESSAGES).contains(&count)
        || messages.is_null()
        || output.is_null()
        || data.is_null()
    {
        return CONVERSATION_ERROR;
    }

    // SAFETY: PAM supplies count message pointers. data points to the live
    // Credentials supplied by verify. The validated pointers are only read.
    let (messages, credentials) = unsafe {
        (
            std::slice::from_raw_parts(messages, count),
            &*data.cast::<Credentials<'_>>(),
        )
    };
    let mut replies = [None; MAX_MESSAGES];
    for (message, reply) in messages.iter().zip(&mut replies) {
        // SAFETY: A non-null entry points to a message owned by PAM for this call.
        let Some(message) = (unsafe { message.as_ref() }) else {
            return CONVERSATION_ERROR;
        };
        *reply = match message.style {
            PROMPT_PASSWORD => Some(credentials.password),
            PROMPT_USERNAME => Some(credentials.user),
            ERROR_MESSAGE | INFORMATION => None,
            _ => return CONVERSATION_ERROR,
        };
    }

    // SAFETY: PAM takes ownership of the C allocations on success. On failure
    // we erase any replies already copied and release all allocated memory.
    unsafe {
        let Some(responses) =
            NonNull::new(libc::calloc(count, size_of::<Response>()).cast::<Response>())
        else {
            return BUFFER_ERROR;
        };
        let responses = responses.as_ptr();
        for (index, reply) in replies[..count].iter().enumerate() {
            let Some(reply) = reply else { continue };
            let text = libc::strdup(reply.as_ptr());
            if text.is_null() {
                for previous in std::slice::from_raw_parts_mut(responses, index) {
                    if !previous.text.is_null() {
                        libc::explicit_bzero(previous.text.cast(), libc::strlen(previous.text));
                        libc::free(previous.text.cast());
                    }
                }
                libc::free(responses.cast());
                return BUFFER_ERROR;
            }
            (*responses.add(index)).text = text;
        }
        *output = responses;
    }
    SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pam_callback_returns_c_owned_responses_in_prompt_order() {
        let credentials = Credentials {
            user: c"test-user",
            password: c"test-only-password",
        };
        let messages = [INFORMATION, PROMPT_USERNAME, PROMPT_PASSWORD].map(|style| Message {
            style,
            _text: ptr::null(),
        });
        let entries = messages.each_ref().map(ptr::from_ref);
        let mut output = ptr::null_mut();

        // SAFETY: The test supplies live inputs and frees the returned C allocations.
        unsafe {
            assert_eq!(
                respond(
                    3,
                    entries.as_ptr(),
                    &mut output,
                    ptr::from_ref(&credentials).cast_mut().cast()
                ),
                SUCCESS,
            );
            let responses = std::slice::from_raw_parts(output, 3);
            assert!(responses[0].text.is_null());
            assert_eq!(CStr::from_ptr(responses[1].text), credentials.user);
            assert_eq!(CStr::from_ptr(responses[2].text), credentials.password);
            assert!(responses.iter().all(|response| response.code == 0));
            for response in responses {
                libc::free(response.text.cast());
            }
            libc::free(output.cast());
        }
    }
}

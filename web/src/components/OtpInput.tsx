import { useEffect, useRef, useState, type ClipboardEvent, type KeyboardEvent } from 'react';

const LEN = 6;
const empty = () => Array<string>(LEN).fill('');

/**
 * Six one-digit boxes for a TOTP code.
 *
 * - Digits only; typing advances to the next box, Backspace clears and steps back,
 *   arrow keys move, pasting (or autofill of) a whole code fills every box.
 * - The boxes themselves carry no `name`, so password managers have nothing to
 *   match a saved password against; the joined code is exposed to the parent form
 *   through a hidden input named `name` (so `new FormData(form).get(name)` works).
 * - Clears itself when the parent <form> is reset.
 * - With `autoSubmit`, calls form.requestSubmit() once all six digits are in.
 */
export function OtpInput({
  name = 'code',
  autoFocus,
  autoSubmit,
  disabled,
  label = 'Mã MFA',
}: {
  name?: string;
  autoFocus?: boolean;
  autoSubmit?: boolean;
  disabled?: boolean;
  label?: string;
}) {
  const [digits, setDigits] = useState<string[]>(empty);
  const boxes = useRef<(HTMLInputElement | null)[]>([]);
  const hidden = useRef<HTMLInputElement>(null);
  const code = digits.join('');

  // Clear on form reset (e.g. after a wrong code).
  useEffect(() => {
    const form = hidden.current?.form;
    if (!form) return;
    const onReset = () => {
      setDigits(empty());
      boxes.current[0]?.focus();
    };
    form.addEventListener('reset', onReset);
    return () => form.removeEventListener('reset', onReset);
  }, []);

  // Boxes are disabled while a request runs; once re-enabled after a cleared
  // (failed) attempt, put the caret back in the first box.
  const wasDisabled = useRef(disabled);
  useEffect(() => {
    if (wasDisabled.current && !disabled && code === '') boxes.current[0]?.focus();
    wasDisabled.current = disabled;
  }, [disabled, code]);

  // Submit once complete. Runs after commit, so the hidden input already holds the code.
  useEffect(() => {
    if (autoSubmit && !disabled && code.length === LEN) hidden.current?.form?.requestSubmit();
  }, [autoSubmit, disabled, code]);

  const focus = (i: number) => {
    const el = boxes.current[Math.max(0, Math.min(LEN - 1, i))];
    el?.focus();
    el?.select();
  };

  // Write `input` (digits only) starting at box `from`; used for typing, paste and autofill.
  const fill = (from: number, input: string) => {
    const d = input.replace(/\D/g, '');
    if (!d) return;
    // A full code always starts at the first box, wherever the caret was.
    const start = d.length >= LEN ? 0 : from;
    setDigits((prev) => {
      const next = [...prev];
      for (let k = 0; k < d.length && start + k < LEN; k++) next[start + k] = d[k];
      return next;
    });
    focus(Math.min(start + d.length, LEN - 1));
  };

  const onKeyDown = (i: number) => (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace') {
      e.preventDefault();
      setDigits((prev) => {
        const next = [...prev];
        if (next[i]) next[i] = '';
        else if (i > 0) next[i - 1] = '';
        return next;
      });
      if (!digits[i]) focus(i - 1);
    } else if (e.key === 'Delete') {
      e.preventDefault();
      setDigits((prev) => prev.map((v, k) => (k === i ? '' : v)));
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      focus(i - 1);
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      focus(i + 1);
    } else if (e.key.length === 1 && !/\d/.test(e.key) && !e.ctrlKey && !e.metaKey) {
      e.preventDefault(); // block letters/symbols outright
    }
  };

  const onPaste = (i: number) => (e: ClipboardEvent<HTMLInputElement>) => {
    e.preventDefault();
    fill(i, e.clipboardData.getData('text'));
  };

  return (
    <div className="otp-boxes" role="group" aria-label={label}>
      {digits.map((v, i) => (
        <input
          key={i}
          ref={(el) => {
            boxes.current[i] = el;
          }}
          type="text"
          className="otp-box mono"
          inputMode="numeric"
          pattern="\d"
          // Only the first box advertises one-time-code; the rest opt out of autofill.
          autoComplete={i === 0 ? 'one-time-code' : 'off'}
          autoCorrect="off"
          spellCheck={false}
          data-1p-ignore=""
          data-lpignore="true"
          data-bwignore="true"
          aria-label={`${label}, chữ số ${i + 1}`}
          value={v}
          required
          disabled={disabled}
          autoFocus={autoFocus && i === 0}
          onFocus={(e) => e.currentTarget.select()}
          onKeyDown={onKeyDown(i)}
          onPaste={onPaste(i)}
          onChange={(e) => {
            const raw = e.currentTarget.value;
            if (raw === '') {
              setDigits((prev) => prev.map((d, k) => (k === i ? '' : d)));
              return;
            }
            // Typing over a filled box leaves old+new in the value: keep only the new part.
            const typed = raw.length > 1 && v && raw.startsWith(v) ? raw.slice(v.length) : raw;
            fill(i, typed);
          }}
        />
      ))}
      <input ref={hidden} type="hidden" name={name} value={code} />
    </div>
  );
}

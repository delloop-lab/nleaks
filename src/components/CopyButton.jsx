import { useEffect, useRef, useState } from 'react';
import { Check, Copy } from 'lucide-react';

export async function copyText(text) {
  const value = String(text ?? '');
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // Fall through to the older approach (for insecure origins or denied permission).
  }
  try {
    const area = document.createElement('textarea');
    area.value = value;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-1000px';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(area);
    return ok;
  } catch {
    return false;
  }
}

export default function CopyButton({ text, label = 'Copy' }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const timer = useRef(null);

  useEffect(() => () => clearTimeout(timer.current), []);

  async function handleClick() {
    const ok = await copyText(text);
    clearTimeout(timer.current);
    if (ok) {
      setCopied(true);
      setFailed(false);
      timer.current = setTimeout(() => setCopied(false), 1700);
    } else {
      setFailed(true);
      timer.current = setTimeout(() => setFailed(false), 1700);
    }
  }

  return (
    <button
      type="button"
      className={`code-copy${copied ? ' is-copied' : ''}`}
      onClick={handleClick}
      aria-label={copied ? 'Copied to clipboard' : label}
    >
      {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
      {copied ? 'Copied' : failed ? 'Press Ctrl+C' : label}
    </button>
  );
}

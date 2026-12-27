import { Fragment } from 'react';

/**
 * Turn `inline code` spans (the backtick convention used in report copy) into
 * real <code> elements while leaving everything else as plain text.
 */
export function renderInline(text) {
  const value = String(text ?? '');
  if (!value.includes('`')) return value;
  const parts = value.split(/(`[^`]+`)/g);
  return parts.map((part, index) => {
    if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) {
      return <code key={index}>{part.slice(1, -1)}</code>;
    }
    return <Fragment key={index}>{part}</Fragment>;
  });
}

import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach } from 'vitest';

// jsdom has no viewport/media engine. Browser tests also exercise the actual CSS.
export function setMedia(width: number, dark = false) {
  window.matchMedia = (media) => {
    const min = media.match(/min-width:\s*([\d.]+)(em|px)/);
    const matches = min
      ? width >= Number(min[1]) * (min[2] === 'em' ? 16 : 1)
      : dark && media.includes('prefers-color-scheme: dark');
    return Object.assign(new EventTarget(), {
      media, matches, onchange: null,
      addListener() {}, removeListener() {},
    });
  };
}

beforeEach(() => { localStorage.clear(); setMedia(1440); });
afterEach(cleanup);

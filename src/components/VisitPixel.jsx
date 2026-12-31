import { useLocation } from 'react-router-dom';

function pageName(pathname) {
  if (pathname === '/') return 'home';
  if (pathname === '/demo') return 'demo';
  if (pathname.startsWith('/scan/')) return 'scan';
  return 'other';
}

/** First-party 1x1 pixel: records aggregate page views in the app's own database. */
export default function VisitPixel() {
  const { pathname } = useLocation();

  return (
    <img
      src={`/api/pixel.gif?source=app&page=${pageName(pathname)}`}
      alt=""
      aria-hidden="true"
      width="1"
      height="1"
      style={{
        position: 'fixed',
        right: 0,
        bottom: 0,
        width: 1,
        height: 1,
        opacity: 0,
        pointerEvents: 'none',
      }}
    />
  );
}

import { useEffect } from 'react';
import { Route, Routes, useLocation } from 'react-router-dom';
import SiteHeader from './components/SiteHeader.jsx';
import SiteFooter from './components/SiteFooter.jsx';
import VisitPixel from './components/VisitPixel.jsx';
import Landing from './pages/Landing.jsx';
import ScanPage from './pages/ScanPage.jsx';
import NotFound from './pages/NotFound.jsx';

/** Scroll to the top on page changes, or to the anchored section when there is a hash. */
function ScrollManager() {
  const { pathname, hash } = useLocation();

  useEffect(() => {
    if (hash) {
      const targetId = decodeURIComponent(hash.slice(1));
      const timer = setTimeout(() => {
        const element = document.getElementById(targetId);
        if (element) element.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 90);
      return () => clearTimeout(timer);
    }
    window.scrollTo(0, 0);
    return undefined;
  }, [pathname, hash]);

  return null;
}

export default function App() {
  return (
    <div className="app">
      <ScrollManager />
      <VisitPixel />
      <SiteHeader />
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/scan/:id" element={<ScanPage />} />
        <Route path="/demo" element={<ScanPage demo />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
      <SiteFooter />
    </div>
  );
}

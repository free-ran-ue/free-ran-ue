import { useNavigate } from 'react-router-dom'
import SignalBackdrop from '../components/backdrop/signal-backdrop'
import Button from '../components/button/button'
import { IconArrowLeft } from '../components/icons/icons'

export default function NotFound() {
  const navigate = useNavigate()

  return (
    <div style={{ position: 'relative', minHeight: '100vh', display: 'grid', placeItems: 'center', padding: '2rem 1rem', overflow: 'hidden' }}>
      <SignalBackdrop variant="hero" />
      <div style={{ position: 'relative', zIndex: 1, textAlign: 'center' }}>
        <div className="mono" style={{ fontSize: '4.5rem', fontWeight: 700, color: 'var(--accent)', lineHeight: 1, letterSpacing: '-0.05em' }}>
          404
        </div>
        <h1 style={{ marginTop: '1rem', fontSize: '1.35rem', color: 'var(--text)' }}>No signal here</h1>
        <p style={{ margin: '0.5rem 0 1.5rem', color: 'var(--text-2)' }}>
          The page you are looking for does not exist.
        </p>
        <Button variant="secondary" icon={<IconArrowLeft size={16} />} onClick={() => navigate('/dashboard')}>
          Back to dashboard
        </Button>
      </div>
    </div>
  )
}

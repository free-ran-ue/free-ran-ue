import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import styles from './login.module.css'
import heroImg from '../assets/free-ran-ue.jpg'
import { consoleApi } from '../apiCfg'
import { useNotifications } from '../hooks/useNotifications'
import SignalBackdrop from '../components/backdrop/signal-backdrop'
import Button from '../components/button/button'
import { Field, TextInput } from '../components/ui/ui'
import { IconArrowRight, IconLock, IconUser } from '../components/icons/icons'

export default function Login() {
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const { addError } = useNotifications()

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    try {
      const response = await consoleApi.apiConsoleLoginPost({ username, password })
      if (response.data.token) {
        localStorage.setItem('token', response.data.token)
        navigate('/dashboard')
      }
    } catch (err: any) {
      addError(err.response?.data?.message || 'Login failed. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className={styles.page}>
      <SignalBackdrop variant="hero" />
      <div className={styles.card}>
        <div className={styles.visual}>
          <img src={heroImg} alt="free-ran-ue gophers: a gNB and a UE" />
          <div className={styles.visualCaption}>
            <span className={styles.tag}>gNB</span>
            <span className={styles.wave} />
            <span className={styles.tag}>UE</span>
          </div>
        </div>

        <form className={styles.form} onSubmit={handleSubmit}>
          <div className={styles.heading}>
            <div className={styles.brand}>
              <img src="/free-ran-ue-favicon.png" alt="" />
              <span>free-ran-ue</span>
            </div>
            <h1>Sign in to the console</h1>
            <p>Trigger handover and dual connectivity on your simulated RAN.</p>
          </div>

          <Field label="Username" htmlFor="username" icon={<IconUser size={16} />}>
            <TextInput
              id="username"
              name="username"
              type="text"
              value={username}
              onChange={e => setUsername(e.target.value)}
              placeholder="admin"
              required
              autoFocus
              autoComplete="username"
            />
          </Field>
          <Field label="Password" htmlFor="password" icon={<IconLock size={16} />}>
            <TextInput
              id="password"
              name="password"
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="••••••••"
              required
              autoComplete="current-password"
            />
          </Field>

          <Button type="submit" block loading={submitting}>
            Sign in
            {!submitting && <IconArrowRight size={16} />}
          </Button>
        </form>
      </div>
      <a className={styles.footer} href="https://github.com/free-ran-ue/free-ran-ue" target="_blank" rel="noreferrer">
        github.com/free-ran-ue/free-ran-ue
      </a>
    </div>
  )
}

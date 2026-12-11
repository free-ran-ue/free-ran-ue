import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'

export type NotificationType = 'error' | 'success'

export interface NotificationItem {
  id: string
  message: string
  type: NotificationType
}

interface NotificationContextType {
  notifications: NotificationItem[]
  addError: (message: string) => string
  addSuccess: (message: string) => string
  removeNotification: (id: string) => void
}

const NotificationContext = createContext<NotificationContextType | undefined>(undefined)

// NotificationProvider keeps one app-wide toast stack, so toasts raised by a page and by a modal never overlap.
export function NotificationProvider({ children }: { children: ReactNode }) {
  const [notifications, setNotifications] = useState<NotificationItem[]>([])
  const seq = useRef(0)

  const addNotification = useCallback((message: string, type: NotificationType) => {
    seq.current += 1
    const id = `${Date.now()}-${seq.current}`
    setNotifications(prev => [...prev, { id, message, type }])
    return id
  }, [])

  const removeNotification = useCallback((id: string) => {
    setNotifications(prev => prev.filter(notification => notification.id !== id))
  }, [])

  const addError = useCallback((message: string) => addNotification(message, 'error'), [addNotification])
  const addSuccess = useCallback((message: string) => addNotification(message, 'success'), [addNotification])

  const value = useMemo(
    () => ({ notifications, addError, addSuccess, removeNotification }),
    [notifications, addError, addSuccess, removeNotification]
  )

  return <NotificationContext.Provider value={value}>{children}</NotificationContext.Provider>
}

export function useNotificationContext() {
  const context = useContext(NotificationContext)
  if (context === undefined) {
    throw new Error('useNotificationContext must be used within a NotificationProvider')
  }
  return context
}

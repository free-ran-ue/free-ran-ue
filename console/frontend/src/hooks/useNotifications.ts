import { useNotificationContext } from '../context/notificationContext'

export function useNotifications() {
  const { addError, addSuccess, removeNotification } = useNotificationContext()
  return { addError, addSuccess, removeNotification }
}

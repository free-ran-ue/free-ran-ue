import { useCallback, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { gnbApi } from '../apiCfg'
import { useGnb } from '../context/gnbContext'
import { useNotifications } from './useNotifications'

export const authOptions = () => ({
  headers: {
    'Authorization': localStorage.getItem('token')
  }
})

// useApiErrorHandler shows the API error message and sends the user back to login when the token is rejected.
export function useApiErrorHandler() {
  const navigate = useNavigate()
  const { addError } = useNotifications()

  return useCallback((error: any, fallback: string) => {
    addError(error.response?.data?.message || fallback)
    if (error.response?.status === 401) {
      setTimeout(() => navigate('/login'), 2000)
    }
  }, [addError, navigate])
}

// useRefreshGnbs re-pulls the info of every gNB in the console and marks unreachable ones offline.
export function useRefreshGnbs() {
  const navigate = useNavigate()
  const { gnbList, addGnb, setGnbStatus } = useGnb()
  const { addError } = useNotifications()
  const [refreshing, setRefreshing] = useState(false)

  const refresh = useCallback(async () => {
    setRefreshing(true)
    let hasError = false
    try {
      for (const gnb of gnbList) {
        try {
          const result = await gnbApi.apiConsoleGnbInfoPost({
            ip: gnb.connection?.ip || '',
            port: gnb.connection?.port || 0
          }, authOptions())
          addGnb(result.data, gnb.connection || { ip: '', port: 0 })
        } catch (error: any) {
          hasError = true
          addError(`gNB ${gnb.gnbInfo?.gnbName} update failed: ${error.response?.data?.message || error.message}`)
          if (error.response?.status === 401) {
            setTimeout(() => navigate('/login'), 2000)
            return false
          }
          setGnbStatus(gnb.gnbInfo?.gnbId || '', 'offline')
        }
      }
    } finally {
      setRefreshing(false)
    }
    return !hasError
  }, [gnbList, addGnb, setGnbStatus, addError, navigate])

  return { refresh, refreshing }
}

import { Routes, Route } from 'react-router-dom'
import Layout from './components/Layout.jsx'
import Home from './pages/Home.jsx'
import ReportView from './pages/ReportView.jsx'
import History from './pages/History.jsx'

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Layout />}>
        <Route index element={<Home />} />
        <Route path="report/:id" element={<ReportView />} />
        <Route path="history" element={<History />} />
      </Route>
    </Routes>
  )
}

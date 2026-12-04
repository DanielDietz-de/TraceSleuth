import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../../App';

const auth = vi.hoisted(() => ({ isAuthenticated: true }));

vi.mock('../../auth/AuthContext', () => ({
  useAuth: () => ({ ...auth, user: { username: 'test', role: 'viewer' }, logout: vi.fn(), login: vi.fn(), isLoading: false }),
}));
vi.mock('../../components/ThemeContext', () => ({
  useTheme: () => ({ isDark: false, toggleTheme: vi.fn() }),
}));
vi.mock('../../pages', async () => {
  const { useParams } = await import('react-router-dom');
  return {
    HomePage: () => <h2>Upload page</h2>,
    AnalysisPage: () => <h2>Analysis {useParams().id}</h2>,
    ResultsPage: () => <h2>Results {useParams().id}</h2>,
    HistoryPage: () => <h2>History page</h2>,
    ComparePage: () => <h2>Compare page</h2>,
  };
});

describe('TraceSleuth router integration', () => {
  beforeEach(() => { auth.isAuthenticated = true; });

  it('navigates through the real application links after authentication', async () => {
    const user = userEvent.setup();
    render(<MemoryRouter initialEntries={['/']}><App /></MemoryRouter>);
    expect(screen.getByRole('heading', { name: 'Upload page' })).toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'History' }));
    expect(await screen.findByRole('heading', { name: 'History page' })).toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Compare' }));
    expect(await screen.findByRole('heading', { name: 'Compare page' })).toBeInTheDocument();
  });

  it.each([['/analysis/capture-123', 'Analysis capture-123'], ['/results/capture-123', 'Results capture-123']])(
    'preserves deep-link parameters for %s', (path, heading) => {
      render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
    },
  );

  it('does not expose authenticated routes to a signed-out user', () => {
    auth.isAuthenticated = false;
    render(<MemoryRouter initialEntries={['/results/capture-123']}><App /></MemoryRouter>);
    expect(screen.getByRole('heading', { name: 'TraceSleuth' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Results capture-123' })).not.toBeInTheDocument();
  });
});

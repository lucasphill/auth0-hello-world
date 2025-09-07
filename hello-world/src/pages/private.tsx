import { useAuth0 } from '@auth0/auth0-react';
import { useState, useEffect } from 'react';

function Private() {
  const { getAccessTokenSilently } = useAuth0();
  const [text, setText] = useState([]);

  useEffect(() => {
    const getFiles = async () => {
      try {
        const token = await getAccessTokenSilently();
        const response = await fetch('http://127.0.0.1:8000/secure', {
          headers: {
            Authorization: `Bearer ${token}`,
          },
        });
        const data = await response.json();
        setText(data);
      } catch (error) {
        console.error(error);
      }
    };
    getFiles();
  }, [getAccessTokenSilently]);

  return (
    <>Private: {text.message ? <>{text.message}</> : <>Erro de permissão</>}</>
  );
}

export default Private;
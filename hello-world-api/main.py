# main.py
import os
from functools import lru_cache
from typing import Dict, List, Optional

import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Security
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer, SecurityScopes
from jose import JWTError, jwt
from starlette.status import HTTP_401_UNAUTHORIZED, HTTP_403_FORBIDDEN
from fastapi.middleware.cors import CORSMiddleware
    
# Carrega as variáveis de ambiente do arquivo .env
load_dotenv()

# --- Configuração Inicial ---
# Criação da instância do FastAPI
app = FastAPI(
    title="Exemplo de API com Auth0",
    description="Implementação de autenticação e autorização com FastAPI e Auth0.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Esquema de segurança para obter o token do cabeçalho de autorização
# Ex: Authorization: Bearer <SEU_TOKEN_JWT>
security_scheme = HTTPBearer()

# --- Classes de Erro Personalizadas ---
class AuthError(HTTPException):
    """Classe de exceção personalizada para erros de autenticação."""

    def __init__(self, error: Dict[str, str], status_code: int):
        super().__init__(status_code=status_code, detail=error)


# --- Lógica de Validação do Token (Auth0) ---

# Função para buscar as chaves públicas (JWKS) do Auth0.
# @lru_cache é um decorador que armazena o resultado da função em cache,
# evitando múltiplas requisições para o mesmo endpoint.
@lru_cache(maxsize=1)
def get_jwks() -> Dict[str, any]:
    """
    Busca o JSON Web Key Set (JWKS) do domínio Auth0.
    O JWKS contém as chaves públicas usadas para verificar a assinatura dos JWTs.
    """
    auth0_domain = os.getenv("AUTH0_DOMAIN")
    if not auth0_domain:
        raise ValueError("AUTH0_DOMAIN não configurado no arquivo .env")
        
    url = f"https://{auth0_domain}/.well-known/jwks.json"
    try:
        response = requests.get(url, timeout=30)
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        raise AuthError(
            error={"code": "jwks_error", "description": f"Não foi possível buscar o JWKS: {e}"},
            status_code=HTTP_401_UNAUTHORIZED,
        ) from e


def verify_token(
    security_scopes: SecurityScopes, token: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme)
) -> Dict[str, any]:
    """
    Valida o token JWT: verifica a assinatura e as 'claims'.
    Além disso, verifica se os 'scopes' necessários estão presentes no token.
    """
    # 1. Validação inicial e obtenção de variáveis de ambiente
    auth0_domain = os.getenv("AUTH0_DOMAIN")
    api_audience = os.getenv("AUTH0_API_AUDIENCE")

    if not all([auth0_domain, api_audience]):
        raise AuthError(
            error={"code": "config_error", "description": "Variáveis de ambiente ausentes."},
            status_code=500,
        )
        
    if token is None:
        raise HTTPException(
            status_code=HTTP_401_UNAUTHORIZED,
            detail="Token de autorização não fornecido."
        )

    # 2. Extrai o header não verificado do token para obter o 'kid' (Key ID)
    try:
        unverified_header = jwt.get_unverified_header(token.credentials)
    except JWTError as e:
        raise AuthError(
            error={"code": "invalid_header", "description": "Cabeçalho do token inválido."},
            status_code=HTTP_401_UNAUTHORIZED,
        ) from e

    if "kid" not in unverified_header:
        raise AuthError(
            error={"code": "invalid_header", "description": "O 'kid' (Key ID) não foi encontrado no cabeçalho do token."},
            status_code=HTTP_401_UNAUTHORIZED,
        )

    # 3. Busca a chave pública (RSA key) correta no JWKS
    jwks = get_jwks()
    rsa_key = {}
    for key in jwks["keys"]:
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {
                "kty": key["kty"],
                "kid": key["kid"],
                "use": key["use"],
                "n": key["n"],
                "e": key["e"],
            }
            break
    
    if not rsa_key:
        raise AuthError(
            error={"code": "invalid_header", "description": "Chave de assinatura inválida não encontrada no JWKS."},
            status_code=HTTP_401_UNAUTHORIZED,
        )

    # 4. Decodifica e verifica o token JWT
    try:
        payload = jwt.decode(
            token.credentials,
            rsa_key,
            algorithms=["RS256"],
            audience=api_audience,
            issuer=f"https://{auth0_domain}/",
        )
    except jwt.ExpiredSignatureError as e:
        raise AuthError(
            error={"code": "token_expired", "description": "O token expirou."},
            status_code=HTTP_401_UNAUTHORIZED,
        ) from e
    except jwt.JWTClaimsError as e:
        raise AuthError(
            error={"code": "invalid_claims", "description": "Claims inválidas. Verifique a audiência e o emissor."},
            status_code=HTTP_401_UNAUTHORIZED,
        ) from e
    except JWTError as e:
        raise AuthError(
            error={"code": "invalid_token", "description": f"Não foi possível validar o token: {e}"},
            status_code=HTTP_401_UNAUTHORIZED,
        ) from e
    except Exception as e:
        raise AuthError(
            error={"code": "internal_error", "description": f"Ocorreu um erro interno: {e}"},
            status_code=500,
        ) from e

    if security_scopes.scopes:
        # Pega scopes do campo 'scope' (string) e do campo 'permissions' (lista)
        token_permissions = payload.get("permissions", [])
        all_scopes = set(token_permissions)
        for required_scope in security_scopes.scopes:
            if required_scope not in all_scopes:
                raise HTTPException(
                    status_code=HTTP_403_FORBIDDEN,
                    detail={
                        "code": "insufficient_permissions",
                        "description": f"Permissões insuficientes. O escopo '{required_scope}' é necessário.",
                    },
                )

    return payload


# --- Endpoints da API ---

@app.get("/", summary="Endpoint público")
def public_endpoint():
    """
    Este endpoint é público e não requer autenticação.
    """
    return {"message": "Olá! Você está em um endpoint público."}


@app.get("/secure", summary="Endpoint protegido")
def secure_endpoint(payload: dict = Security(verify_token, scopes=[])):
    """
    Este endpoint requer um token JWT válido, mas não exige nenhum scope específico.
    A função `verify_token` é injetada como uma dependência de segurança.
    """
    # A variável 'payload' contém as claims decodificadas do token.
    user_id = payload.get("sub") # 'sub' é o subject, geralmente o ID do usuário.
    return {"message": f"Olá, usuário {user_id}! Você está em um endpoint seguro."}


@app.get("/secure-scoped", summary="Endpoint protegido com escopos")
def secure_scoped_endpoint(payload: dict = Security(verify_token, scopes=["files:read"])):
    """
    Este endpoint requer um token JWT válido que contenha o scope 'read:messages'.
    Se o token for válido mas não tiver o scope, um erro 403 Forbidden será retornado.
    """
    user_id = payload.get("sub")
    return {"message": f"Olá, usuário {user_id}! Você tem permissão para ler mensagens."}

# --- Instruções para Execução (via terminal) ---
# 1. Instale as dependências:
#    pip install "fastapi[all]" python-dotenv python-jose requests
#
# 2. Crie um arquivo .env na raiz do projeto com o conteúdo de .env.example e preencha suas credenciais.
#
# 3. Execute o servidor de desenvolvimento:
#    uvicorn main:app --reload
#
# 4. Acesse a documentação interativa em: http://127.0.0.1:8000/docs

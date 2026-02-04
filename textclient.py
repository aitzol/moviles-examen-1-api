import requests
import random

API_URL = "http://localhost:8000"

def create_user():
    username = "testusertoken" + str(random.randint(1000, 9999))
    password = "testpass"
    response = requests.post(f"{API_URL}/users", json={"username": username, "password": password})
    response = requests.post(f"{API_URL}/login", json={"username": username, "password": password})    
    return response.json()


def add_city(token, city_name):
    response = requests.post(f"{API_URL}/cities", json={"name": city_name},headers={"Authorization": f"Bearer {token}"})
    return response.json()

def add_tree(name, latin_name, photo_url, city_id, token):
    response = requests.post(f"{API_URL}/trees", json={
        "name": name,
        "latin_name": latin_name,
        "photo_url": photo_url,
        "city_id": city_id
    }, headers={"Authorization": f"Bearer {token}"})
    return response.json()

def get_cities(token):
    response = requests.get(f"{API_URL}/cities", headers={"Authorization": f"Bearer {token}"})
    return response.json()

def get_user_trees(city_id, token):
    response = requests.get(f"{API_URL}/trees/{city_id}", headers={"Authorization": f"Bearer {token}"})
    return response.json()  

if __name__ == "__main__":
    print("Creating user...")
    result = create_user()
    print("User created:", result)
    token = result.get("token")  # Assuming token contains user_id for simplicity
    print("Adding city...")
    city_result = add_city(token, "Test City")
    print("City added:", city_result)
    print("Fetching cities...")
    cities = get_cities(token)
    print("Cities fetched:", cities) 
    city_id = cities.get("cities")[0].get("id")
    print("Adding tree...")
    sample_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAUA"
    tree_result = add_tree("Test Tree", "Testus Treeus", sample_b64, city_id, token)
    print("Tree added:", tree_result)
    
    print("Fetching trees for city...")
    city_id =  cities['cities'][0]["id"] if cities["cities"] else 1
    trees = get_user_trees(city_id, token)
    print("Trees fetched:", trees)  
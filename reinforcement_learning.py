import os
import numpy as np
import tensorflow as tf

class DeepRLAgent:
    """
    Deep Q-Learning agent for adaptive payload selection using TensorFlow.
    """
    def __init__(self, num_payloads, feature_list, epsilon=0.2, gamma=0.9, model_path="datasets/dqn_model.h5"):
        """
        Args:
            num_payloads (int): Number of possible payloads (actions).
            feature_list (list): List of all possible features (for one-hot encoding).
            epsilon (float): Exploration rate.
            gamma (float): Discount factor.
            model_path (str): Path to save/load the model.
        """
        self.num_payloads = num_payloads
        self.feature_list = feature_list
        self.state_dim = len(feature_list)
        self.epsilon = epsilon
        self.gamma = gamma
        self.model_path = model_path
        self.model = self.build_model()
        self.load_model()

    def build_model(self):
        model = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(self.state_dim,)),
            tf.keras.layers.Dense(32, activation='relu'),
            tf.keras.layers.Dense(self.num_payloads)
        ])
        model.compile(optimizer='adam', loss='mse')
        return model

    def save_model(self):
        self.model.save(self.model_path)

    def load_model(self):
        if os.path.exists(self.model_path):
            self.model = tf.keras.models.load_model(self.model_path)

    def state_to_vector(self, app_features):
        # One-hot encode features
        return np.array([1 if f in app_features else 0 for f in self.feature_list], dtype=np.float32)

    def select_payload(self, state_vector, possible_payloads):
        if np.random.rand() < self.epsilon:
            return np.random.choice(possible_payloads)
        q_values = self.model.predict(state_vector.reshape(1, -1))[0]
        best_idx = np.argmax(q_values)
        return possible_payloads[best_idx]

    def update(self, state_vector, action_idx, reward, next_state_vector):
        q_values = self.model.predict(state_vector.reshape(1, -1))[0]
        next_q_values = self.model.predict(next_state_vector.reshape(1, -1))[0]
        target = q_values.copy()
        target[action_idx] = reward + self.gamma * np.max(next_q_values)
        self.model.fit(state_vector.reshape(1, -1), target.reshape(1, -1), verbose=0)
        self.save_model()